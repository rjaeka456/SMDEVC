#include "smdevc_native.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

enum {
    STATE_INIT = 0,
    STATE_MONITORING = 1,
    STATE_NORMAL = 2,
    STATE_SUSPICIOUS = 3,
    STATE_ATTACK_CONFIRMED = 4
};

typedef struct {
    int n;
    int benign;
    int abnormal;
    long window_index;
    int has_active;
} compliance_window_t;

struct smdevc_detector {
    smdevc_config_t config;
    int state;
    compliance_window_t active;
    int closed_count;
    double beta_denom;
    double beta_hat;
    double mean_compliance;
    int has_beta_hat;
    int consecutive_abnormal_windows;
    long last_window_index;
    int has_last_window;
};

typedef struct {
    int rule_id;
    int applicable;
    int violation;
} rule_signal_t;

static int is_enabled(const smdevc_config_t *config, int rule_id) {
    return (config->enabled_rules_mask & (1u << (rule_id - 1))) != 0u;
}

static int has_num(const smdevc_event_t *event, int field) {
    return field >= 0 && field < SMDEVC_NUM_FIELD_COUNT && event->has_num[field];
}

static double num_or_zero(const smdevc_event_t *event, int field) {
    return has_num(event, field) ? event->num[field] : 0.0;
}

static int bool_is_true(const smdevc_event_t *event, int field) {
    return field >= 0 && field < SMDEVC_BOOL_FIELD_COUNT && event->has_bool[field] && event->bool_value[field];
}

static int bool_is_false(const smdevc_event_t *event, int field) {
    return field >= 0 && field < SMDEVC_BOOL_FIELD_COUNT && event->has_bool[field] && !event->bool_value[field];
}

static rule_signal_t make_signal(int rule_id, int applicable, int violation) {
    rule_signal_t signal;
    signal.rule_id = rule_id;
    signal.applicable = applicable;
    signal.violation = applicable ? violation : 0;
    return signal;
}

static int contains_ci(const char *text, const char *needle) {
    if (text == NULL || needle == NULL || *needle == '\0') {
        return 0;
    }
    size_t nlen = strlen(needle);
    for (const char *p = text; *p != '\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' && (char)tolower((unsigned char)p[i]) == (char)tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) {
            return 1;
        }
    }
    return 0;
}

static int text_contains_any(const char *text, const char **words, int count) {
    for (int i = 0; i < count; ++i) {
        if (contains_ci(text, words[i])) {
            return 1;
        }
    }
    return 0;
}

static int allowed_port(const int *ports, int count, int port) {
    for (int i = 0; i < count; ++i) {
        if (ports[i] == port) {
            return 1;
        }
    }
    return 0;
}

static double max_present(const smdevc_event_t *event, const int *fields, int count, int *present) {
    double max_value = 0.0;
    *present = 0;
    for (int i = 0; i < count; ++i) {
        int field = fields[i];
        if (has_num(event, field)) {
            if (!*present || event->num[field] > max_value) {
                max_value = event->num[field];
            }
            *present = 1;
        }
    }
    return max_value;
}

static int any_present_num(const smdevc_event_t *event, const int *fields, int count) {
    for (int i = 0; i < count; ++i) {
        if (has_num(event, fields[i])) {
            return 1;
        }
    }
    return 0;
}

static int any_present_bool(const smdevc_event_t *event, const int *fields, int count) {
    for (int i = 0; i < count; ++i) {
        int field = fields[i];
        if (field >= 0 && field < SMDEVC_BOOL_FIELD_COUNT && event->has_bool[field]) {
            return 1;
        }
    }
    return 0;
}

static int parse_disallowed_port_list(const char *text, const smdevc_config_t *config) {
    if (text == NULL || *text == '\0') {
        return 0;
    }
    const char *p = text;
    while (*p != '\0') {
        while (*p != '\0' && (*p == ',' || isspace((unsigned char)*p))) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        char *end = NULL;
        double value = strtod(p, &end);
        if (end == p) {
            while (*p != '\0' && *p != ',') {
                ++p;
            }
            continue;
        }
        int port = (int)value;
        if (!allowed_port(config->allowed_dst_ports, config->allowed_dst_port_count, port)) {
            return 1;
        }
        p = end;
    }
    return 0;
}

static rule_signal_t br1_allowed_ports(const smdevc_config_t *config, const smdevc_event_t *event) {
    const int count_fields[] = {
        SMF_INBOUND_ACCESS_UNIQUE_DST_PORTS,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_5S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_10S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_30S,
    };
    int access_available = any_present_num(event, count_fields, 4);
    for (int i = 0; i < SMDEVC_PORT_LIST_COUNT; ++i) {
        if (event->has_port_list[i]) {
            access_available = 1;
        }
    }
    int applicable = access_available || has_num(event, SMF_SRC_PORT) || has_num(event, SMF_DST_PORT);
    if (!applicable) {
        return make_signal(1, 0, 0);
    }
    int violation = 0;
    if (access_available) {
        int present = 0;
        double max_count = max_present(event, count_fields, 4, &present);
        if (present && max_count > (double)config->allowed_dst_port_count) {
            violation = 1;
        } else {
            for (int i = 0; i < SMDEVC_PORT_LIST_COUNT; ++i) {
                if (event->has_port_list[i] && parse_disallowed_port_list(event->port_lists[i], config)) {
                    violation = 1;
                    break;
                }
            }
        }
    } else if (has_num(event, SMF_DST_PORT)) {
        int dst_port = (int)event->num[SMF_DST_PORT];
        if (!allowed_port(config->allowed_dst_ports, config->allowed_dst_port_count, dst_port)) {
            violation = 1;
        }
    }
    if (!access_available && has_num(event, SMF_SRC_PORT)) {
        int src_port = (int)event->num[SMF_SRC_PORT];
        if (!config->allow_ephemeral_src_ports) {
            if (!allowed_port(config->allowed_src_ports, config->allowed_src_port_count, src_port)) {
                violation = 1;
            }
        } else if (src_port < config->ephemeral_port_min &&
                   !allowed_port(config->allowed_src_ports, config->allowed_src_port_count, src_port)) {
            violation = 1;
        }
    }
    return make_signal(1, 1, violation);
}

static rule_signal_t br2_new_accesses(const smdevc_config_t *config, const smdevc_event_t *event) {
    const int access_ports[] = {
        SMF_INBOUND_ACCESS_UNIQUE_DST_PORTS,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_5S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_10S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_30S,
    };
    const int access_services[] = {
        SMF_INBOUND_ACCESS_UNIQUE_SERVICES,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_5S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_10S,
        SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_30S,
    };
    const int inbound_ports[] = {
        SMF_INBOUND_UNIQUE_DST_PORTS,
        SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_5S,
        SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_10S,
        SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_30S,
    };
    const int inbound_services[] = {
        SMF_INBOUND_UNIQUE_SERVICES,
        SMF_ROLLING_INBOUND_UNIQUE_SERVICES_5S,
        SMF_ROLLING_INBOUND_UNIQUE_SERVICES_10S,
        SMF_ROLLING_INBOUND_UNIQUE_SERVICES_30S,
    };
    const int fallback_ports[] = {
        SMF_UNIQUE_DST_PORTS,
        SMF_ROLLING_UNIQUE_DST_PORTS_5S,
        SMF_ROLLING_UNIQUE_DST_PORTS_10S,
        SMF_ROLLING_UNIQUE_DST_PORTS_30S,
    };
    const int fallback_services[] = {
        SMF_UNIQUE_SERVICES,
        SMF_ROLLING_UNIQUE_SERVICES_5S,
        SMF_ROLLING_UNIQUE_SERVICES_10S,
        SMF_ROLLING_UNIQUE_SERVICES_30S,
    };
    const int *ports = fallback_ports;
    const int *services = fallback_services;
    int access_available = any_present_num(event, access_ports, 4) || any_present_num(event, access_services, 4);
    int inbound_available = any_present_num(event, inbound_ports, 4) || any_present_num(event, inbound_services, 4);
    if (access_available) {
        ports = access_ports;
        services = access_services;
    } else if (inbound_available) {
        ports = inbound_ports;
        services = inbound_services;
    }
    int any_candidate = any_present_num(event, ports, 4) || any_present_num(event, services, 4);
    if (!any_candidate) {
        return make_signal(2, 0, 0);
    }
    int violation = 0;
    for (int i = 0; i < 4; ++i) {
        if (has_num(event, ports[i]) && event->num[ports[i]] > config->new_dst_port_threshold) {
            violation = 1;
        }
        if (has_num(event, services[i]) && event->num[services[i]] > config->new_service_threshold) {
            violation = 1;
        }
    }
    return make_signal(2, 1, violation);
}

static rule_signal_t br3_downloads(const smdevc_event_t *event) {
    const char *download_words[] = {"download", "wget", "curl"};
    int op_download = event->has_operation && text_contains_any(event->operation, download_words, 3);
    int related = event->has_bool[SMB_DOWNLOAD_FLAG] || op_download;
    if (!related) {
        return make_signal(3, 0, 0);
    }
    int download = bool_is_true(event, SMB_DOWNLOAD_FLAG) || op_download;
    int unauthorized = bool_is_false(event, SMB_AUTHORIZED) || bool_is_true(event, SMB_UNTRUSTED_DOWNLOAD_SOURCE);
    return make_signal(3, 1, download && unauthorized);
}

static rule_signal_t br4_file_manipulation(const smdevc_event_t *event) {
    const char *op_words[] = {"create", "delete", "modify", "move", "rename", "chmod", "chown", "encrypt", "decrypt"};
    const int bools[] = {
        SMB_FILE_OPERATION_FLAG,
        SMB_PERMISSION_CHANGE_FLAG,
        SMB_CRYPTO_OPERATION_FLAG,
        SMB_SUSPICIOUS_FILE_ACTIVITY_PROXY,
    };
    int op_related = event->has_operation && text_contains_any(event->operation, op_words, 9);
    int related = any_present_bool(event, bools, 4) || op_related;
    if (!related) {
        return make_signal(4, 0, 0);
    }
    int flagged = bool_is_true(event, SMB_FILE_OPERATION_FLAG) ||
                  bool_is_true(event, SMB_PERMISSION_CHANGE_FLAG) ||
                  bool_is_true(event, SMB_CRYPTO_OPERATION_FLAG) ||
                  op_related;
    int suspicious = bool_is_true(event, SMB_SUSPICIOUS_FILE_ACTIVITY_PROXY) ||
                     bool_is_true(event, SMB_CHARGING_UNRELATED_CRYPTO);
    int violation = flagged && (bool_is_false(event, SMB_AUTHORIZED) || suspicious);
    return make_signal(4, 1, violation);
}

static rule_signal_t br5_compute_power(const smdevc_config_t *config, const smdevc_event_t *event) {
    int related = event->has_bool[SMB_COMPUTE_OPERATION_FLAG] ||
                  event->has_bool[SMB_SUSPICIOUS_COMPUTE_FLAG] ||
                  has_num(event, SMF_CPU_USAGE) ||
                  has_num(event, SMF_POWER_DEVIATION_SCORE) ||
                  has_num(event, SMF_RESOURCE_DEVIATION_SCORE);
    if (!related) {
        return make_signal(5, 0, 0);
    }
    int violation = 0;
    if (bool_is_true(event, SMB_SUSPICIOUS_COMPUTE_FLAG)) {
        violation = 1;
    }
    if (bool_is_true(event, SMB_COMPUTE_OPERATION_FLAG) && bool_is_false(event, SMB_AUTHORIZED)) {
        violation = 1;
    }
    if (has_num(event, SMF_CPU_USAGE) && event->num[SMF_CPU_USAGE] > config->cpu_usage_threshold &&
        bool_is_false(event, SMB_AUTHORIZED)) {
        violation = 1;
    }
    if (has_num(event, SMF_POWER_DEVIATION_SCORE) &&
        event->num[SMF_POWER_DEVIATION_SCORE] > config->power_deviation_threshold &&
        bool_is_true(event, SMB_SUSPICIOUS_COMPUTE_FLAG)) {
        violation = 1;
    }
    return make_signal(5, 1, violation);
}

static int proto_is_connectionless_flood(const char *protocol) {
    if (protocol == NULL) {
        return 0;
    }
    return contains_ci(protocol, "UDP") || contains_ci(protocol, "ICMP") ||
           strcmp(protocol, "17") == 0 || strcmp(protocol, "17.0") == 0 ||
           strcmp(protocol, "1") == 0 || strcmp(protocol, "1.0") == 0 ||
           strcmp(protocol, "58") == 0 || strcmp(protocol, "58.0") == 0;
}

static rule_signal_t br6_rate_limits(const smdevc_config_t *config, const smdevc_event_t *event) {
    const int inbound_check[] = {
        SMF_INBOUND_PACKET_RATE,
        SMF_INBOUND_FLOW_RATE,
        SMF_ROLLING_INBOUND_PACKET_RATE_5S,
        SMF_ROLLING_INBOUND_FLOW_RATE_5S,
    };
    int inbound_available = any_present_num(event, inbound_check, 4);
    int applicable = has_num(event, SMF_PACKET_COUNT) || has_num(event, SMF_FLOW_COUNT) ||
                     has_num(event, SMF_CONNECTION_RATE) || has_num(event, SMF_REQUEST_COUNT);
    int violation = 0;
    if (has_num(event, SMF_CONNECTION_RATE)) {
        applicable = 1;
        if (event->num[SMF_CONNECTION_RATE] > config->connection_rate_threshold) {
            violation = 1;
        }
    }
    const int packet_fields[] = {
        inbound_available ? SMF_INBOUND_PACKET_RATE : SMF_PACKET_RATE,
        inbound_available ? SMF_ROLLING_INBOUND_PACKET_RATE_5S : SMF_ROLLING_PACKET_RATE_5S,
        inbound_available ? SMF_ROLLING_INBOUND_PACKET_RATE_10S : SMF_ROLLING_PACKET_RATE_10S,
        inbound_available ? SMF_ROLLING_INBOUND_PACKET_RATE_30S : SMF_ROLLING_PACKET_RATE_30S,
    };
    const int flow_fields[] = {
        inbound_available ? SMF_INBOUND_FLOW_RATE : SMF_FLOW_RATE,
        inbound_available ? SMF_ROLLING_INBOUND_FLOW_RATE_5S : SMF_ROLLING_FLOW_RATE_5S,
        inbound_available ? SMF_ROLLING_INBOUND_FLOW_RATE_10S : SMF_ROLLING_FLOW_RATE_10S,
        inbound_available ? SMF_ROLLING_INBOUND_FLOW_RATE_30S : SMF_ROLLING_FLOW_RATE_30S,
    };
    for (int i = 0; i < 4; ++i) {
        if (has_num(event, packet_fields[i])) {
            applicable = 1;
            if (event->num[packet_fields[i]] > config->packet_rate_threshold) {
                violation = 1;
            }
        }
        if (has_num(event, flow_fields[i])) {
            applicable = 1;
            if (event->num[flow_fields[i]] > config->flow_rate_threshold) {
                violation = 1;
            }
        }
    }
    const int request_fields[] = {
        SMF_SYN_RATE,
        SMF_ROLLING_SYN_RATE_5S,
        SMF_ROLLING_SYN_RATE_10S,
        SMF_ROLLING_SYN_RATE_30S,
        SMF_RST_RATE,
        SMF_ROLLING_RST_RATE_5S,
        SMF_ROLLING_RST_RATE_10S,
        SMF_ROLLING_RST_RATE_30S,
        SMF_REQUEST_COUNT,
    };
    for (int i = 0; i < 9; ++i) {
        if (has_num(event, request_fields[i])) {
            applicable = 1;
            if (event->num[request_fields[i]] > config->request_rate_threshold) {
                violation = 1;
            }
        }
    }
    int session_field = inbound_available ? SMF_INBOUND_FLOW_COUNT : SMF_FLOW_COUNT;
    if (has_num(event, session_field)) {
        applicable = 1;
        if (event->num[session_field] > config->active_session_threshold) {
            violation = 1;
        }
    }
    double packet_rate = 0.0;
    int has_packet = 0;
    int primary_packet_field = inbound_available ? SMF_INBOUND_PACKET_RATE : SMF_PACKET_RATE;
    if (has_num(event, primary_packet_field)) {
        packet_rate = event->num[primary_packet_field];
        has_packet = 1;
    }
    if (event->has_protocol && has_packet && proto_is_connectionless_flood(event->protocol) &&
        packet_rate > config->packet_rate_threshold) {
        applicable = 1;
        violation = 1;
    }
    if (!applicable) {
        return make_signal(6, 0, 0);
    }
    return make_signal(6, 1, violation);
}

static rule_signal_t br7_resource_deviation(const smdevc_config_t *config, const smdevc_event_t *event) {
    int applicable = has_num(event, SMF_CPU_USAGE) ||
                     has_num(event, SMF_MEMORY_USAGE) ||
                     has_num(event, SMF_HPC_INSTRUCTION_COUNT) ||
                     has_num(event, SMF_HPC_CACHE_MISS_COUNT) ||
                     has_num(event, SMF_POWER_DEVIATION_SCORE) ||
                     has_num(event, SMF_RESOURCE_DEVIATION_SCORE) ||
                     event->has_bool[SMB_POWER_SPIKE_PROXY] ||
                     has_num(event, SMF_CURRENT_A) ||
                     has_num(event, SMF_VOLTAGE_V);
    if (!applicable) {
        return make_signal(7, 0, 0);
    }
    int violation = 0;
    if (has_num(event, SMF_CPU_USAGE) && event->num[SMF_CPU_USAGE] > config->cpu_usage_threshold) {
        violation = 1;
    }
    if (has_num(event, SMF_MEMORY_USAGE) && event->num[SMF_MEMORY_USAGE] > config->memory_usage_threshold) {
        violation = 1;
    }
    if (has_num(event, SMF_HPC_INSTRUCTION_COUNT) &&
        event->num[SMF_HPC_INSTRUCTION_COUNT] > config->hpc_instruction_threshold) {
        violation = 1;
    }
    if (has_num(event, SMF_HPC_CACHE_MISS_COUNT) &&
        event->num[SMF_HPC_CACHE_MISS_COUNT] > config->hpc_cache_miss_threshold) {
        violation = 1;
    }
    if (has_num(event, SMF_POWER_DEVIATION_SCORE) &&
        event->num[SMF_POWER_DEVIATION_SCORE] > config->power_deviation_threshold) {
        violation = 1;
    }
    if (has_num(event, SMF_RESOURCE_DEVIATION_SCORE) &&
        event->num[SMF_RESOURCE_DEVIATION_SCORE] > config->resource_deviation_threshold) {
        violation = 1;
    }
    if (bool_is_true(event, SMB_POWER_SPIKE_PROXY)) {
        violation = 1;
    }
    return make_signal(7, 1, violation);
}

static rule_signal_t br10_auth_before_charging(const smdevc_event_t *event) {
    const char *start_words[] = {"charging_started", "start_charging"};
    int event_start = event->has_event_type && text_contains_any(event->event_type, start_words, 2);
    if (!event->has_bool[SMB_CHARGING_STARTED] && !event_start) {
        return make_signal(10, 0, 0);
    }
    int charging_started = bool_is_true(event, SMB_CHARGING_STARTED) || event_start;
    int violation = charging_started && bool_is_false(event, SMB_AUTHENTICATED);
    return make_signal(10, 1, violation);
}

static rule_signal_t br11_trusted_ocpp(const smdevc_event_t *event) {
    int applicable = has_num(event, SMF_UNTRUSTED_PEER_PACKET_COUNT) ||
                     has_num(event, SMF_UNTRUSTED_PEER_FLOW_COUNT);
    if (!applicable) {
        return make_signal(11, 0, 0);
    }
    double rolling = 0.0;
    int present = 0;
    const int fields[] = {
        SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_5S,
        SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_10S,
        SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_30S,
    };
    rolling = max_present(event, fields, 3, &present);
    int violation = (num_or_zero(event, SMF_UNTRUSTED_PEER_PACKET_COUNT) > 0.0) ||
                    (num_or_zero(event, SMF_UNTRUSTED_PEER_FLOW_COUNT) > 0.0) ||
                    (present && rolling > 0.0);
    return make_signal(11, 1, violation);
}

static rule_signal_t evaluate_rule(const smdevc_config_t *config, const smdevc_event_t *event, int rule_id) {
    switch (rule_id) {
        case 1:
            return br1_allowed_ports(config, event);
        case 2:
            return br2_new_accesses(config, event);
        case 3:
            return br3_downloads(event);
        case 4:
            return br4_file_manipulation(event);
        case 5:
            return br5_compute_power(config, event);
        case 6:
            return br6_rate_limits(config, event);
        case 7:
            return br7_resource_deviation(config, event);
        case 10:
            return br10_auth_before_charging(event);
        case 11:
            return br11_trusted_ocpp(event);
        default:
            return make_signal(rule_id, 0, 0);
    }
}

void smdevc_default_config(smdevc_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->enabled_rules_mask = 0x0FFFu;
    config->allowed_dst_ports[0] = 80;
    config->allowed_dst_ports[1] = 443;
    config->allowed_dst_ports[2] = 9000;
    config->allowed_dst_ports[3] = 15118;
    config->allowed_dst_port_count = 4;
    config->allow_ephemeral_src_ports = 1;
    config->ephemeral_port_min = 1024;
    config->new_dst_port_threshold = 10.0;
    config->new_service_threshold = 10.0;
    config->connection_rate_threshold = 100.0;
    config->packet_rate_threshold = 500.0;
    config->flow_rate_threshold = 100.0;
    config->request_rate_threshold = 100.0;
    config->active_session_threshold = 1000.0;
    config->cpu_usage_threshold = 95.0;
    config->memory_usage_threshold = 95.0;
    config->hpc_instruction_threshold = 1e9;
    config->hpc_cache_miss_threshold = 1e8;
    config->power_deviation_threshold = 3.0;
    config->resource_deviation_threshold = 3.0;
    config->window_size_sec = 1.0;
    config->epsilon = 1e-6;
    config->min_compliance_windows = 5;
    config->compliance_threshold = 0.85;
    config->recovery_threshold = 0.95;
    config->consecutive_abnormal_threshold = 3;
}

smdevc_detector_t *smdevc_create(const smdevc_config_t *config) {
    smdevc_detector_t *detector = (smdevc_detector_t *)calloc(1, sizeof(smdevc_detector_t));
    if (detector == NULL) {
        return NULL;
    }
    if (config != NULL) {
        detector->config = *config;
    } else {
        smdevc_default_config(&detector->config);
    }
    detector->state = STATE_INIT;
    detector->mean_compliance = 1.0;
    return detector;
}

void smdevc_reset(smdevc_detector_t *detector) {
    if (detector == NULL) {
        return;
    }
    smdevc_config_t config = detector->config;
    memset(detector, 0, sizeof(*detector));
    detector->config = config;
    detector->state = STATE_INIT;
    detector->mean_compliance = 1.0;
}

void smdevc_free(smdevc_detector_t *detector) {
    free(detector);
}

static double active_compliance(const smdevc_detector_t *detector) {
    if (!detector->active.has_active || detector->active.n == 0) {
        return 1.0;
    }
    return (double)detector->active.benign / (double)detector->active.n;
}

static double close_active(smdevc_detector_t *detector) {
    if (!detector->active.has_active) {
        return -1.0;
    }
    double compliance = active_compliance(detector);
    double eps = detector->config.epsilon;
    double clipped = compliance;
    if (clipped < eps) {
        clipped = eps;
    }
    if (clipped > 1.0 - eps) {
        clipped = 1.0 - eps;
    }
    detector->closed_count += 1;
    detector->beta_denom += log(1.0 / (1.0 - clipped));
    if (detector->beta_denom > 0.0 && isfinite(detector->beta_denom)) {
        detector->beta_hat = (double)detector->closed_count / detector->beta_denom;
        detector->mean_compliance = 1.0 / (1.0 + detector->beta_hat);
        detector->has_beta_hat = isfinite(detector->mean_compliance);
        if (!detector->has_beta_hat) {
            detector->mean_compliance = 1.0;
        }
    } else {
        detector->mean_compliance = 1.0;
        detector->has_beta_hat = 0;
    }
    detector->active.has_active = 0;
    return compliance;
}

static void observe(smdevc_detector_t *detector, long window_index, int raw_abnormal) {
    if (!detector->active.has_active) {
        detector->active.has_active = 1;
        detector->active.window_index = window_index;
        detector->active.n = 0;
        detector->active.benign = 0;
        detector->active.abnormal = 0;
    }
    if (detector->active.window_index != window_index) {
        close_active(detector);
        detector->active.has_active = 1;
        detector->active.window_index = window_index;
        detector->active.n = 0;
        detector->active.benign = 0;
        detector->active.abnormal = 0;
    }
    detector->active.n += 1;
    if (raw_abnormal) {
        detector->active.abnormal += 1;
    } else {
        detector->active.benign += 1;
    }
}

static int compliance_confirms_attack(const smdevc_detector_t *detector) {
    return detector->closed_count >= detector->config.min_compliance_windows &&
           detector->mean_compliance < detector->config.compliance_threshold;
}

int smdevc_predict(smdevc_detector_t *detector, const smdevc_event_t *event, smdevc_result_t *result) {
    if (detector == NULL || event == NULL || result == NULL) {
        return -1;
    }
    if (detector->state == STATE_INIT) {
        detector->state = STATE_MONITORING;
    }

    uint32_t asi = 0u;
    uint32_t violated_mask = 0u;
    int raw_abnormal = 0;
    for (int rule_id = 1; rule_id <= 12; ++rule_id) {
        if (!is_enabled(&detector->config, rule_id)) {
            continue;
        }
        rule_signal_t signal = evaluate_rule(&detector->config, event, rule_id);
        if (signal.violation) {
            uint32_t bit = 1u << (rule_id - 1);
            asi |= bit;
            violated_mask |= bit;
            raw_abnormal = 1;
        }
    }

    double size = detector->config.window_size_sec > 1e-9 ? detector->config.window_size_sec : 1e-9;
    double timestamp = event->has_timestamp ? event->timestamp : 0.0;
    long window_index = (long)floor(timestamp / size);
    if (detector->has_last_window && detector->last_window_index != window_index) {
        double closed = close_active(detector);
        if (closed >= 0.0) {
            if (closed < detector->config.compliance_threshold) {
                detector->consecutive_abnormal_windows += 1;
            } else {
                detector->consecutive_abnormal_windows = 0;
            }
        }
    }
    detector->last_window_index = window_index;
    detector->has_last_window = 1;
    observe(detector, window_index, raw_abnormal);

    int confirmed_by_compliance = compliance_confirms_attack(detector);
    int confirmed_by_consecutive = detector->consecutive_abnormal_windows >= detector->config.consecutive_abnormal_threshold;
    int confirmed_attack = detector->state == STATE_ATTACK_CONFIRMED ||
                           confirmed_by_compliance ||
                           confirmed_by_consecutive;

    if (detector->state == STATE_ATTACK_CONFIRMED) {
    } else if (confirmed_attack) {
        detector->state = STATE_ATTACK_CONFIRMED;
    } else if (raw_abnormal) {
        detector->state = STATE_SUSPICIOUS;
    } else if (detector->state == STATE_SUSPICIOUS) {
        if (detector->mean_compliance >= detector->config.recovery_threshold) {
            detector->state = STATE_NORMAL;
        }
    } else {
        detector->state = STATE_NORMAL;
    }

    result->state = detector->state;
    result->raw_abnormal = (uint8_t)raw_abnormal;
    result->confirmed_attack = (uint8_t)(detector->state == STATE_ATTACK_CONFIRMED);
    result->asi = asi;
    result->violated_rules_mask = violated_mask;
    result->window_compliance = active_compliance(detector);
    result->mean_compliance = detector->mean_compliance;
    result->beta_hat = detector->beta_hat;
    result->has_beta_hat = (uint8_t)detector->has_beta_hat;
    return 0;
}
