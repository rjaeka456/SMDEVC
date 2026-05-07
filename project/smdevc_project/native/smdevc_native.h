#ifndef SMDEVC_NATIVE_H
#define SMDEVC_NATIVE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SMDEVC_MAX_ALLOWED_PORTS 32
#define SMDEVC_NUM_FIELD_COUNT 77
#define SMDEVC_BOOL_FIELD_COUNT 13
#define SMDEVC_PORT_LIST_COUNT 4

typedef enum {
    SMF_SRC_PORT = 0,
    SMF_DST_PORT,
    SMF_UNIQUE_DST_PORTS,
    SMF_UNIQUE_SERVICES,
    SMF_ROLLING_UNIQUE_DST_PORTS_5S,
    SMF_ROLLING_UNIQUE_DST_PORTS_10S,
    SMF_ROLLING_UNIQUE_DST_PORTS_30S,
    SMF_ROLLING_UNIQUE_SERVICES_5S,
    SMF_ROLLING_UNIQUE_SERVICES_10S,
    SMF_ROLLING_UNIQUE_SERVICES_30S,
    SMF_INBOUND_UNIQUE_DST_PORTS,
    SMF_INBOUND_UNIQUE_SERVICES,
    SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_5S,
    SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_10S,
    SMF_ROLLING_INBOUND_UNIQUE_DST_PORTS_30S,
    SMF_ROLLING_INBOUND_UNIQUE_SERVICES_5S,
    SMF_ROLLING_INBOUND_UNIQUE_SERVICES_10S,
    SMF_ROLLING_INBOUND_UNIQUE_SERVICES_30S,
    SMF_INBOUND_ACCESS_UNIQUE_DST_PORTS,
    SMF_INBOUND_ACCESS_UNIQUE_SERVICES,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_5S,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_10S,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_DST_PORTS_30S,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_5S,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_10S,
    SMF_ROLLING_INBOUND_ACCESS_UNIQUE_SERVICES_30S,
    SMF_CONNECTION_RATE,
    SMF_PACKET_RATE,
    SMF_FLOW_RATE,
    SMF_ROLLING_PACKET_RATE_5S,
    SMF_ROLLING_PACKET_RATE_10S,
    SMF_ROLLING_PACKET_RATE_30S,
    SMF_ROLLING_FLOW_RATE_5S,
    SMF_ROLLING_FLOW_RATE_10S,
    SMF_ROLLING_FLOW_RATE_30S,
    SMF_INBOUND_PACKET_RATE,
    SMF_INBOUND_FLOW_RATE,
    SMF_INBOUND_FLOW_COUNT,
    SMF_ROLLING_INBOUND_PACKET_RATE_5S,
    SMF_ROLLING_INBOUND_PACKET_RATE_10S,
    SMF_ROLLING_INBOUND_PACKET_RATE_30S,
    SMF_ROLLING_INBOUND_FLOW_RATE_5S,
    SMF_ROLLING_INBOUND_FLOW_RATE_10S,
    SMF_ROLLING_INBOUND_FLOW_RATE_30S,
    SMF_SYN_RATE,
    SMF_ROLLING_SYN_RATE_5S,
    SMF_ROLLING_SYN_RATE_10S,
    SMF_ROLLING_SYN_RATE_30S,
    SMF_RST_RATE,
    SMF_ROLLING_RST_RATE_5S,
    SMF_ROLLING_RST_RATE_10S,
    SMF_ROLLING_RST_RATE_30S,
    SMF_REQUEST_COUNT,
    SMF_FLOW_COUNT,
    SMF_PACKET_COUNT,
    SMF_CPU_USAGE,
    SMF_MEMORY_USAGE,
    SMF_HPC_INSTRUCTION_COUNT,
    SMF_HPC_CACHE_MISS_COUNT,
    SMF_POWER_DEVIATION_SCORE,
    SMF_RESOURCE_DEVIATION_SCORE,
    SMF_CURRENT_A,
    SMF_VOLTAGE_V,
    SMF_UNTRUSTED_PEER_PACKET_COUNT,
    SMF_UNTRUSTED_PEER_FLOW_COUNT,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_5S,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_10S,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_COUNT_30S,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_RATE_5S,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_RATE_10S,
    SMF_ROLLING_UNTRUSTED_PEER_PACKET_RATE_30S,
    SMF_SYSCALL_READ_COUNT,
    SMF_SYSCALL_WRITE_COUNT,
    SMF_SYSCALL_OPEN_COUNT,
    SMF_SYSCALL_CLOSE_COUNT,
    SMF_HOST_EVENT_COUNT,
    SMF_POWER_W
} smdevc_num_field_t;

typedef enum {
    SMB_AUTHORIZED = 0,
    SMB_DOWNLOAD_FLAG,
    SMB_UNTRUSTED_DOWNLOAD_SOURCE,
    SMB_FILE_OPERATION_FLAG,
    SMB_PERMISSION_CHANGE_FLAG,
    SMB_CRYPTO_OPERATION_FLAG,
    SMB_CHARGING_UNRELATED_CRYPTO,
    SMB_SUSPICIOUS_FILE_ACTIVITY_PROXY,
    SMB_COMPUTE_OPERATION_FLAG,
    SMB_SUSPICIOUS_COMPUTE_FLAG,
    SMB_POWER_SPIKE_PROXY,
    SMB_CHARGING_STARTED,
    SMB_AUTHENTICATED
} smdevc_bool_field_t;

typedef struct {
    uint32_t enabled_rules_mask;
    int allowed_dst_ports[SMDEVC_MAX_ALLOWED_PORTS];
    int allowed_dst_port_count;
    int allowed_src_ports[SMDEVC_MAX_ALLOWED_PORTS];
    int allowed_src_port_count;
    int allow_ephemeral_src_ports;
    int ephemeral_port_min;
    double new_dst_port_threshold;
    double new_service_threshold;
    double connection_rate_threshold;
    double packet_rate_threshold;
    double flow_rate_threshold;
    double request_rate_threshold;
    double active_session_threshold;
    double cpu_usage_threshold;
    double memory_usage_threshold;
    double hpc_instruction_threshold;
    double hpc_cache_miss_threshold;
    double power_deviation_threshold;
    double resource_deviation_threshold;
    double window_size_sec;
    double epsilon;
    int min_compliance_windows;
    double compliance_threshold;
    double recovery_threshold;
    int consecutive_abnormal_threshold;
} smdevc_config_t;

typedef struct {
    double timestamp;
    uint8_t has_timestamp;
    double num[SMDEVC_NUM_FIELD_COUNT];
    uint8_t has_num[SMDEVC_NUM_FIELD_COUNT];
    uint8_t bool_value[SMDEVC_BOOL_FIELD_COUNT];
    uint8_t has_bool[SMDEVC_BOOL_FIELD_COUNT];
    const char *protocol;
    uint8_t has_protocol;
    const char *operation;
    uint8_t has_operation;
    const char *event_type;
    uint8_t has_event_type;
    const char *port_lists[SMDEVC_PORT_LIST_COUNT];
    uint8_t has_port_list[SMDEVC_PORT_LIST_COUNT];
} smdevc_event_t;

typedef struct {
    int state;
    uint8_t raw_abnormal;
    uint8_t confirmed_attack;
    uint32_t asi;
    uint32_t violated_rules_mask;
    double window_compliance;
    double mean_compliance;
    double beta_hat;
    uint8_t has_beta_hat;
} smdevc_result_t;

typedef struct smdevc_detector smdevc_detector_t;

void smdevc_default_config(smdevc_config_t *config);
smdevc_detector_t *smdevc_create(const smdevc_config_t *config);
void smdevc_reset(smdevc_detector_t *detector);
void smdevc_free(smdevc_detector_t *detector);
int smdevc_predict(smdevc_detector_t *detector, const smdevc_event_t *event, smdevc_result_t *result);

#ifdef __cplusplus
}
#endif

#endif
