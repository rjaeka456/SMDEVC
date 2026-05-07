#define _GNU_SOURCE

#include "smdevc_native.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define MAX_COLUMNS 4096
#define HASH_LOAD_FACTOR 2

typedef struct {
    char *sample_id;
    int label;
    int evaluate;
    int occupied;
} label_entry_t;

typedef struct {
    label_entry_t *entries;
    size_t capacity;
    size_t size;
} label_map_t;

typedef struct {
    int num_index;
    int bool_index;
    int port_list_index;
} column_map_t;

typedef struct {
    const char *test_csv;
    const char *labels_csv;
    const char *predictions_csv;
    const char *summary_csv;
    const char *decision_field;
    smdevc_config_t config;
} cli_options_t;

typedef struct {
    long tn;
    long fp;
    long fn;
    long tp;
} confusion_t;

typedef struct {
    confusion_t confusion;
    long samples;
    long evaluated;
    double inference_sec;
} metrics_accumulator_t;

static char *xstrdup(const char *text) {
    size_t length = strlen(text);
    char *copy = (char *)malloc(length + 1);
    if (copy == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    memcpy(copy, text, length + 1);
    return copy;
}

static uint64_t fnv1a(const char *text) {
    uint64_t hash = 1469598103934665603ull;
    while (*text != '\0') {
        hash ^= (unsigned char)*text++;
        hash *= 1099511628211ull;
    }
    return hash;
}

static size_t next_power_of_two(size_t value) {
    size_t result = 1;
    while (result < value) {
        result <<= 1;
    }
    return result;
}

static void label_map_init(label_map_t *map, size_t expected) {
    map->capacity = next_power_of_two(expected * HASH_LOAD_FACTOR + 16);
    map->size = 0;
    map->entries = (label_entry_t *)calloc(map->capacity, sizeof(label_entry_t));
    if (map->entries == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
}

static void label_map_free(label_map_t *map) {
    if (map->entries == NULL) {
        return;
    }
    for (size_t i = 0; i < map->capacity; ++i) {
        if (map->entries[i].occupied) {
            free(map->entries[i].sample_id);
        }
    }
    free(map->entries);
}

static void label_map_put(label_map_t *map, const char *sample_id, int label, int evaluate) {
    uint64_t hash = fnv1a(sample_id);
    size_t index = (size_t)hash & (map->capacity - 1);
    while (map->entries[index].occupied) {
        if (strcmp(map->entries[index].sample_id, sample_id) == 0) {
            map->entries[index].label = label;
            map->entries[index].evaluate = evaluate;
            return;
        }
        index = (index + 1) & (map->capacity - 1);
    }
    map->entries[index].sample_id = xstrdup(sample_id);
    map->entries[index].label = label;
    map->entries[index].evaluate = evaluate;
    map->entries[index].occupied = 1;
    map->size += 1;
}

static label_entry_t *label_map_get(label_map_t *map, const char *sample_id) {
    uint64_t hash = fnv1a(sample_id);
    size_t index = (size_t)hash & (map->capacity - 1);
    while (map->entries[index].occupied) {
        if (strcmp(map->entries[index].sample_id, sample_id) == 0) {
            return &map->entries[index];
        }
        index = (index + 1) & (map->capacity - 1);
    }
    return NULL;
}

static int parse_csv_line(char *line, char **fields, int max_fields) {
    int count = 0;
    int in_quotes = 0;
    char *read = line;
    char *write = line;
    fields[count++] = write;
    while (*read != '\0') {
        char c = *read++;
        if (in_quotes) {
            if (c == '"') {
                if (*read == '"') {
                    *write++ = '"';
                    ++read;
                } else {
                    in_quotes = 0;
                }
            } else {
                *write++ = c;
            }
        } else {
            if (c == '"') {
                in_quotes = 1;
            } else if (c == ',') {
                *write++ = '\0';
                if (count < max_fields) {
                    fields[count++] = write;
                }
            } else if (c == '\n' || c == '\r') {
                break;
            } else {
                *write++ = c;
            }
        }
    }
    *write = '\0';
    return count;
}

static int parse_bool(const char *text, int *present) {
    *present = 0;
    if (text == NULL || *text == '\0') {
        return 0;
    }
    if (strcmp(text, "1") == 0 || strcasecmp(text, "true") == 0 || strcasecmp(text, "yes") == 0 ||
        strcasecmp(text, "y") == 0 || strcasecmp(text, "t") == 0 ||
        strcasecmp(text, "attack") == 0 || strcasecmp(text, "malicious") == 0 ||
        strcasecmp(text, "abnormal") == 0) {
        *present = 1;
        return 1;
    }
    if (strcmp(text, "0") == 0 || strcasecmp(text, "false") == 0 || strcasecmp(text, "no") == 0 ||
        strcasecmp(text, "n") == 0 || strcasecmp(text, "f") == 0 ||
        strcasecmp(text, "benign") == 0 || strcasecmp(text, "normal") == 0) {
        *present = 1;
        return 0;
    }
    return 0;
}

static double parse_double(const char *text, int *present) {
    *present = 0;
    if (text == NULL || *text == '\0') {
        return 0.0;
    }
    char *end = NULL;
    errno = 0;
    double value = strtod(text, &end);
    if (end == text || errno == ERANGE || !isfinite(value)) {
        return 0.0;
    }
    *present = 1;
    return value;
}

static int num_field_index(const char *name) {
    static const char *names[SMDEVC_NUM_FIELD_COUNT] = {
        "src_port",
        "dst_port",
        "unique_dst_ports",
        "unique_services",
        "rolling_unique_dst_ports_5s",
        "rolling_unique_dst_ports_10s",
        "rolling_unique_dst_ports_30s",
        "rolling_unique_services_5s",
        "rolling_unique_services_10s",
        "rolling_unique_services_30s",
        "inbound_unique_dst_ports",
        "inbound_unique_services",
        "rolling_inbound_unique_dst_ports_5s",
        "rolling_inbound_unique_dst_ports_10s",
        "rolling_inbound_unique_dst_ports_30s",
        "rolling_inbound_unique_services_5s",
        "rolling_inbound_unique_services_10s",
        "rolling_inbound_unique_services_30s",
        "inbound_access_unique_dst_ports",
        "inbound_access_unique_services",
        "rolling_inbound_access_unique_dst_ports_5s",
        "rolling_inbound_access_unique_dst_ports_10s",
        "rolling_inbound_access_unique_dst_ports_30s",
        "rolling_inbound_access_unique_services_5s",
        "rolling_inbound_access_unique_services_10s",
        "rolling_inbound_access_unique_services_30s",
        "connection_rate",
        "packet_rate",
        "flow_rate",
        "rolling_packet_rate_5s",
        "rolling_packet_rate_10s",
        "rolling_packet_rate_30s",
        "rolling_flow_rate_5s",
        "rolling_flow_rate_10s",
        "rolling_flow_rate_30s",
        "inbound_packet_rate",
        "inbound_flow_rate",
        "inbound_flow_count",
        "rolling_inbound_packet_rate_5s",
        "rolling_inbound_packet_rate_10s",
        "rolling_inbound_packet_rate_30s",
        "rolling_inbound_flow_rate_5s",
        "rolling_inbound_flow_rate_10s",
        "rolling_inbound_flow_rate_30s",
        "syn_rate",
        "rolling_syn_rate_5s",
        "rolling_syn_rate_10s",
        "rolling_syn_rate_30s",
        "rst_rate",
        "rolling_rst_rate_5s",
        "rolling_rst_rate_10s",
        "rolling_rst_rate_30s",
        "request_count",
        "flow_count",
        "packet_count",
        "cpu_usage",
        "memory_usage",
        "hpc_instruction_count",
        "hpc_cache_miss_count",
        "power_deviation_score",
        "resource_deviation_score",
        "current_a",
        "voltage_v",
        "untrusted_peer_packet_count",
        "untrusted_peer_flow_count",
        "rolling_untrusted_peer_packet_count_5s",
        "rolling_untrusted_peer_packet_count_10s",
        "rolling_untrusted_peer_packet_count_30s",
        "rolling_untrusted_peer_packet_rate_5s",
        "rolling_untrusted_peer_packet_rate_10s",
        "rolling_untrusted_peer_packet_rate_30s",
        "syscall_read_count",
        "syscall_write_count",
        "syscall_open_count",
        "syscall_close_count",
        "host_event_count",
        "power_w",
    };
    for (int i = 0; i < SMDEVC_NUM_FIELD_COUNT; ++i) {
        if (strcmp(name, names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static int bool_field_index(const char *name) {
    static const char *names[SMDEVC_BOOL_FIELD_COUNT] = {
        "authorized",
        "download_flag",
        "untrusted_download_source",
        "file_operation_flag",
        "permission_change_flag",
        "crypto_operation_flag",
        "charging_unrelated_crypto",
        "suspicious_file_activity_proxy",
        "compute_operation_flag",
        "suspicious_compute_flag",
        "power_spike_proxy",
        "charging_started",
        "authenticated",
    };
    for (int i = 0; i < SMDEVC_BOOL_FIELD_COUNT; ++i) {
        if (strcmp(name, names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static int port_list_index(const char *name) {
    static const char *names[SMDEVC_PORT_LIST_COUNT] = {
        "inbound_access_dst_ports",
        "rolling_inbound_access_dst_ports_5s",
        "rolling_inbound_access_dst_ports_10s",
        "rolling_inbound_access_dst_ports_30s",
    };
    for (int i = 0; i < SMDEVC_PORT_LIST_COUNT; ++i) {
        if (strcmp(name, names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_column(char **headers, int count, const char *name) {
    for (int i = 0; i < count; ++i) {
        if (strcmp(headers[i], name) == 0) {
            return i;
        }
    }
    return -1;
}

static long count_lines(const char *path) {
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        return 0;
    }
    long count = 0;
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        if (ch == '\n') {
            ++count;
        }
    }
    fclose(file);
    return count;
}

static int load_labels(const char *path, label_map_t *map) {
    long lines = count_lines(path);
    label_map_init(map, (size_t)(lines > 1 ? lines : 16));
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        fprintf(stderr, "failed to open labels CSV: %s\n", path);
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    char *fields[MAX_COLUMNS];
    ssize_t nread = getline(&line, &cap, file);
    if (nread < 0) {
        fclose(file);
        free(line);
        return -1;
    }
    int header_count = parse_csv_line(line, fields, MAX_COLUMNS);
    int sample_col = find_column(fields, header_count, "sample_id");
    int label_col = find_column(fields, header_count, "binary_label");
    int role_col = find_column(fields, header_count, "window_role");
    if (sample_col < 0 || label_col < 0) {
        fprintf(stderr, "labels CSV must contain sample_id and binary_label\n");
        fclose(file);
        free(line);
        return -1;
    }
    while ((nread = getline(&line, &cap, file)) >= 0) {
        int count = parse_csv_line(line, fields, MAX_COLUMNS);
        if (sample_col >= count || label_col >= count) {
            continue;
        }
        int label = atoi(fields[label_col]);
        int evaluate = 1;
        if (role_col >= 0 && role_col < count && strcmp(fields[role_col], "evaluate") != 0) {
            evaluate = 0;
        }
        label_map_put(map, fields[sample_col], label, evaluate);
    }
    fclose(file);
    free(line);
    return 0;
}

static void metrics_update(metrics_accumulator_t *metrics, int y_true, int y_pred, int evaluate) {
    metrics->samples += 1;
    if (!evaluate) {
        return;
    }
    metrics->evaluated += 1;
    if (y_true == 1 && y_pred == 1) {
        metrics->confusion.tp += 1;
    } else if (y_true == 0 && y_pred == 0) {
        metrics->confusion.tn += 1;
    } else if (y_true == 0 && y_pred == 1) {
        metrics->confusion.fp += 1;
    } else if (y_true == 1 && y_pred == 0) {
        metrics->confusion.fn += 1;
    }
}

static double div0(double num, double den) {
    return den == 0.0 ? 0.0 : num / den;
}

static double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static void parse_enabled_rules(smdevc_config_t *config, const char *text) {
    config->enabled_rules_mask = 0u;
    const char *p = text;
    while (*p != '\0') {
        char *end = NULL;
        long value = strtol(p, &end, 10);
        if (end != p && value >= 1 && value <= 12) {
            config->enabled_rules_mask |= 1u << (value - 1);
        }
        p = (*end == ',') ? end + 1 : end;
        if (p == end && *p != '\0') {
            ++p;
        }
    }
}

static void parse_allowed_ports(smdevc_config_t *config, const char *text) {
    config->allowed_dst_port_count = 0;
    const char *p = text;
    while (*p != '\0' && config->allowed_dst_port_count < SMDEVC_MAX_ALLOWED_PORTS) {
        char *end = NULL;
        long value = strtol(p, &end, 10);
        if (end != p) {
            config->allowed_dst_ports[config->allowed_dst_port_count++] = (int)value;
        }
        p = (*end == ',') ? end + 1 : end;
        if (p == end && *p != '\0') {
            ++p;
        }
    }
}

static void usage(const char *program) {
    fprintf(stderr,
            "Usage: %s --test-csv PATH --labels-csv PATH --summary-csv PATH [--predictions-csv PATH] [options]\n",
            program);
}

static int parse_args(int argc, char **argv, cli_options_t *options) {
    smdevc_default_config(&options->config);
    options->decision_field = "confirmed_attack";
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        const char *value = (i + 1 < argc) ? argv[i + 1] : NULL;
#define NEED_VALUE()                  \
    do {                              \
        if (value == NULL) {          \
            usage(argv[0]);           \
            return -1;                \
        }                             \
        ++i;                          \
    } while (0)
        if (strcmp(arg, "--test-csv") == 0) {
            NEED_VALUE();
            options->test_csv = value;
        } else if (strcmp(arg, "--labels-csv") == 0) {
            NEED_VALUE();
            options->labels_csv = value;
        } else if (strcmp(arg, "--predictions-csv") == 0) {
            NEED_VALUE();
            options->predictions_csv = value;
        } else if (strcmp(arg, "--summary-csv") == 0) {
            NEED_VALUE();
            options->summary_csv = value;
        } else if (strcmp(arg, "--decision-field") == 0) {
            NEED_VALUE();
            options->decision_field = value;
        } else if (strcmp(arg, "--enabled-rules") == 0) {
            NEED_VALUE();
            parse_enabled_rules(&options->config, value);
        } else if (strcmp(arg, "--allowed-dst-ports") == 0) {
            NEED_VALUE();
            parse_allowed_ports(&options->config, value);
        } else if (strcmp(arg, "--new-dst-port-threshold") == 0) {
            NEED_VALUE();
            options->config.new_dst_port_threshold = atof(value);
        } else if (strcmp(arg, "--new-service-threshold") == 0) {
            NEED_VALUE();
            options->config.new_service_threshold = atof(value);
        } else if (strcmp(arg, "--connection-rate-threshold") == 0) {
            NEED_VALUE();
            options->config.connection_rate_threshold = atof(value);
        } else if (strcmp(arg, "--packet-rate-threshold") == 0) {
            NEED_VALUE();
            options->config.packet_rate_threshold = atof(value);
        } else if (strcmp(arg, "--flow-rate-threshold") == 0) {
            NEED_VALUE();
            options->config.flow_rate_threshold = atof(value);
        } else if (strcmp(arg, "--request-rate-threshold") == 0) {
            NEED_VALUE();
            options->config.request_rate_threshold = atof(value);
        } else if (strcmp(arg, "--active-session-threshold") == 0) {
            NEED_VALUE();
            options->config.active_session_threshold = atof(value);
        } else if (strcmp(arg, "--resource-deviation-threshold") == 0) {
            NEED_VALUE();
            options->config.resource_deviation_threshold = atof(value);
        } else if (strcmp(arg, "--power-deviation-threshold") == 0) {
            NEED_VALUE();
            options->config.power_deviation_threshold = atof(value);
        } else if (strcmp(arg, "--cpu-usage-threshold") == 0) {
            NEED_VALUE();
            options->config.cpu_usage_threshold = atof(value);
        } else if (strcmp(arg, "--memory-usage-threshold") == 0) {
            NEED_VALUE();
            options->config.memory_usage_threshold = atof(value);
        } else if (strcmp(arg, "--hpc-instruction-threshold") == 0) {
            NEED_VALUE();
            options->config.hpc_instruction_threshold = atof(value);
        } else if (strcmp(arg, "--hpc-cache-miss-threshold") == 0) {
            NEED_VALUE();
            options->config.hpc_cache_miss_threshold = atof(value);
        } else if (strcmp(arg, "--min-compliance-windows") == 0) {
            NEED_VALUE();
            options->config.min_compliance_windows = atoi(value);
        } else if (strcmp(arg, "--compliance-threshold") == 0) {
            NEED_VALUE();
            options->config.compliance_threshold = atof(value);
        } else if (strcmp(arg, "--recovery-threshold") == 0) {
            NEED_VALUE();
            options->config.recovery_threshold = atof(value);
        } else if (strcmp(arg, "--consecutive-abnormal-threshold") == 0) {
            NEED_VALUE();
            options->config.consecutive_abnormal_threshold = atoi(value);
        } else {
            usage(argv[0]);
            return -1;
        }
#undef NEED_VALUE
    }
    if (options->test_csv == NULL || options->labels_csv == NULL || options->summary_csv == NULL) {
        usage(argv[0]);
        return -1;
    }
    return 0;
}

static int write_summary(const cli_options_t *options, const metrics_accumulator_t *metrics) {
    FILE *file = fopen(options->summary_csv, "w");
    if (file == NULL) {
        fprintf(stderr, "failed to open summary CSV: %s\n", options->summary_csv);
        return -1;
    }
    double tp = (double)metrics->confusion.tp;
    double tn = (double)metrics->confusion.tn;
    double fp = (double)metrics->confusion.fp;
    double fn = (double)metrics->confusion.fn;
    double total = tp + tn + fp + fn;
    double accuracy = div0(tp + tn, total);
    double precision = div0(tp, tp + fp);
    double recall = div0(tp, tp + fn);
    double f1 = div0(2.0 * precision * recall, precision + recall);
    double tnr = div0(tn, tn + fp);
    double fpr = div0(fp, fp + tn);
    double fnr = div0(fn, fn + tp);
    double balanced_accuracy = (recall + tnr) / 2.0;
    double denom = sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
    double mcc = div0(tp * tn - fp * fn, denom);
    double avg_sec = div0(metrics->inference_sec, (double)metrics->samples);
    fprintf(file,
            "method,samples,evaluated,accuracy,precision,recall,f1_score,balanced_accuracy,mcc,tpr,tnr,fpr,fnr,avg_inference_time_sec,total_inference_sec,tn,fp,fn,tp\n");
    fprintf(file,
            "smdevc_native_standalone,%ld,%ld,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%.17g,%ld,%ld,%ld,%ld\n",
            metrics->samples,
            metrics->evaluated,
            accuracy,
            precision,
            recall,
            f1,
            balanced_accuracy,
            mcc,
            recall,
            tnr,
            fpr,
            fnr,
            avg_sec,
            metrics->inference_sec,
            metrics->confusion.tn,
            metrics->confusion.fp,
            metrics->confusion.fn,
            metrics->confusion.tp);
    fclose(file);
    return 0;
}

int main(int argc, char **argv) {
    cli_options_t options;
    memset(&options, 0, sizeof(options));
    if (parse_args(argc, argv, &options) != 0) {
        return 2;
    }

    label_map_t labels;
    if (load_labels(options.labels_csv, &labels) != 0) {
        return 2;
    }

    FILE *test = fopen(options.test_csv, "r");
    if (test == NULL) {
        fprintf(stderr, "failed to open test CSV: %s\n", options.test_csv);
        label_map_free(&labels);
        return 2;
    }
    FILE *predictions = NULL;
    if (options.predictions_csv != NULL) {
        predictions = fopen(options.predictions_csv, "w");
        if (predictions == NULL) {
            fprintf(stderr, "failed to open predictions CSV: %s\n", options.predictions_csv);
            fclose(test);
            label_map_free(&labels);
            return 2;
        }
        fprintf(predictions,
                "sample_id,y_true,y_pred,raw_abnormal,confirmed_attack,ASI,violated_rules,window_compliance,mean_compliance,beta_hat\n");
    }

    char *line = NULL;
    size_t cap = 0;
    char *fields[MAX_COLUMNS];
    if (getline(&line, &cap, test) < 0) {
        fprintf(stderr, "empty test CSV\n");
        fclose(test);
        label_map_free(&labels);
        free(line);
        return 2;
    }
    int header_count = parse_csv_line(line, fields, MAX_COLUMNS);
    column_map_t *maps = (column_map_t *)calloc((size_t)header_count, sizeof(column_map_t));
    if (maps == NULL) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }
    int sample_col = -1;
    int scenario_col = -1;
    int timestamp_col = -1;
    int protocol_col = -1;
    int operation_col = -1;
    int event_type_col = -1;
    for (int i = 0; i < header_count; ++i) {
        maps[i].num_index = num_field_index(fields[i]);
        maps[i].bool_index = bool_field_index(fields[i]);
        maps[i].port_list_index = port_list_index(fields[i]);
        if (strcmp(fields[i], "sample_id") == 0) {
            sample_col = i;
        } else if (strcmp(fields[i], "scenario_run_id") == 0) {
            scenario_col = i;
        } else if (strcmp(fields[i], "timestamp") == 0) {
            timestamp_col = i;
        } else if (strcmp(fields[i], "protocol") == 0) {
            protocol_col = i;
        } else if (strcmp(fields[i], "operation") == 0) {
            operation_col = i;
        } else if (strcmp(fields[i], "event_type") == 0) {
            event_type_col = i;
        }
    }
    if (sample_col < 0) {
        fprintf(stderr, "test CSV must contain sample_id\n");
        return 2;
    }

    smdevc_detector_t *detector = smdevc_create(&options.config);
    if (detector == NULL) {
        fprintf(stderr, "failed to create detector\n");
        return 2;
    }

    metrics_accumulator_t metrics;
    memset(&metrics, 0, sizeof(metrics));
    char *previous_scenario = NULL;

    while (getline(&line, &cap, test) >= 0) {
        int count = parse_csv_line(line, fields, MAX_COLUMNS);
        if (sample_col >= count) {
            continue;
        }
        const char *sample_id = fields[sample_col];
        const char *scenario = (scenario_col >= 0 && scenario_col < count) ? fields[scenario_col] : "";
        if (previous_scenario != NULL && strcmp(previous_scenario, scenario) != 0) {
            smdevc_reset(detector);
        }
        if (previous_scenario == NULL || strcmp(previous_scenario, scenario) != 0) {
            free(previous_scenario);
            previous_scenario = xstrdup(scenario);
        }

        smdevc_event_t event;
        memset(&event, 0, sizeof(event));
        if (timestamp_col >= 0 && timestamp_col < count) {
            int present = 0;
            double value = parse_double(fields[timestamp_col], &present);
            if (present) {
                event.timestamp = value;
                event.has_timestamp = 1;
            }
        }
        if (protocol_col >= 0 && protocol_col < count && fields[protocol_col][0] != '\0') {
            event.protocol = fields[protocol_col];
            event.has_protocol = 1;
        }
        if (operation_col >= 0 && operation_col < count && fields[operation_col][0] != '\0') {
            event.operation = fields[operation_col];
            event.has_operation = 1;
        }
        if (event_type_col >= 0 && event_type_col < count && fields[event_type_col][0] != '\0') {
            event.event_type = fields[event_type_col];
            event.has_event_type = 1;
        }
        for (int i = 0; i < header_count && i < count; ++i) {
            if (maps[i].num_index >= 0) {
                int present = 0;
                double value = parse_double(fields[i], &present);
                if (present) {
                    event.num[maps[i].num_index] = value;
                    event.has_num[maps[i].num_index] = 1;
                }
            }
            if (maps[i].bool_index >= 0) {
                int present = 0;
                int value = parse_bool(fields[i], &present);
                if (present) {
                    event.bool_value[maps[i].bool_index] = (uint8_t)value;
                    event.has_bool[maps[i].bool_index] = 1;
                }
            }
            if (maps[i].port_list_index >= 0 && fields[i][0] != '\0') {
                event.port_lists[maps[i].port_list_index] = fields[i];
                event.has_port_list[maps[i].port_list_index] = 1;
            }
        }

        double start = monotonic_seconds();
        smdevc_result_t result;
        memset(&result, 0, sizeof(result));
        if (smdevc_predict(detector, &event, &result) != 0) {
            fprintf(stderr, "prediction failed\n");
            break;
        }
        metrics.inference_sec += monotonic_seconds() - start;

        label_entry_t *label = label_map_get(&labels, sample_id);
        int y_true = label != NULL ? label->label : 0;
        int evaluate = label != NULL ? label->evaluate : 1;
        int y_pred = strcmp(options.decision_field, "raw_abnormal") == 0 ? result.raw_abnormal : result.confirmed_attack;
        metrics_update(&metrics, y_true, y_pred, evaluate);
        if (predictions != NULL) {
            fprintf(predictions,
                    "%s,%d,%d,%d,%d,%u,",
                    sample_id,
                    y_true,
                    y_pred,
                    result.raw_abnormal,
                    result.confirmed_attack,
                    result.asi);
            int first = 1;
            for (int rule_id = 1; rule_id <= 12; ++rule_id) {
                if (result.violated_rules_mask & (1u << (rule_id - 1))) {
                    fprintf(predictions, "%sBR-%d", first ? "" : "|", rule_id);
                    first = 0;
                }
            }
            fprintf(predictions,
                    ",%.17g,%.17g,",
                    result.window_compliance,
                    result.mean_compliance);
            if (result.has_beta_hat) {
                fprintf(predictions, "%.17g\n", result.beta_hat);
            } else {
                fprintf(predictions, "\n");
            }
        }
    }

    int status = write_summary(&options, &metrics);
    printf("{\"method\":\"smdevc_native_standalone\",\"samples\":%ld,\"evaluated\":%ld,\"summary\":\"%s\"}\n",
           metrics.samples,
           metrics.evaluated,
           options.summary_csv);

    free(previous_scenario);
    smdevc_free(detector);
    free(maps);
    free(line);
    if (predictions != NULL) {
        fclose(predictions);
    }
    fclose(test);
    label_map_free(&labels);
    return status == 0 ? 0 : 1;
}
