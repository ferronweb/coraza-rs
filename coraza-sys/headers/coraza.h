/*
 * Copyright 2022 OWASP Coraza contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef CORAZA_H
#define CORAZA_H

#include <stdint.h>

typedef struct coraza_intervention_t {
    char *action;
    int status;
    int pause;
    int disruptive;
    char *data;
    int rule_id;
} coraza_intervention_t;

typedef uintptr_t coraza_waf_config_t;
typedef uintptr_t coraza_waf_t;
typedef uintptr_t coraza_transaction_t;
typedef uintptr_t coraza_matched_rule_t;

typedef enum coraza_result_t {
    CORAZA_ERROR = -1,
    CORAZA_OK = 0,
    CORAZA_INTERRUPTION = 1,
} coraza_result_t;

typedef enum coraza_debug_log_level_t {
    CORAZA_DEBUG_LOG_LEVEL_UNKNOWN,
    CORAZA_DEBUG_LOG_LEVEL_TRACE,
    CORAZA_DEBUG_LOG_LEVEL_DEBUG,
    CORAZA_DEBUG_LOG_LEVEL_INFO,
    CORAZA_DEBUG_LOG_LEVEL_WARN,
    CORAZA_DEBUG_LOG_LEVEL_ERROR,
} coraza_debug_log_level_t;

typedef void (*coraza_debug_log_cb)(void *, coraza_debug_log_level_t, const char *msg, const char *fields);

typedef enum coraza_severity_t {
    CORAZA_SEVERITY_UNKNOWN,
    CORAZA_SEVERITY_DEBUG,
    CORAZA_SEVERITY_INFO,
    CORAZA_SEVERITY_NOTICE,
    CORAZA_SEVERITY_WARNING,
    CORAZA_SEVERITY_ERROR,
    CORAZA_SEVERITY_CRITICAL,
    CORAZA_SEVERITY_ALERT,
    CORAZA_SEVERITY_EMERGENCY,
} coraza_severity_t;

typedef void (*coraza_error_cb)(void *, coraza_matched_rule_t);

/* WAF Configuration & Lifecycle */
coraza_waf_config_t coraza_new_waf_config(void);
int coraza_rules_add(coraza_waf_config_t c, const char *directives);
int coraza_rules_add_file(coraza_waf_config_t c, const char *file);
int coraza_add_debug_log_callback(coraza_waf_config_t c, coraza_debug_log_cb cb, void *userContext);
int coraza_add_error_callback(coraza_waf_config_t c, coraza_error_cb cb, void *userContext);
int coraza_free_waf_config(coraza_waf_config_t config);

/* WAF Lifecycle */
coraza_waf_t coraza_new_waf(coraza_waf_config_t config, char **er);
int coraza_rules_count(coraza_waf_t w);
int coraza_rules_merge(coraza_waf_t w1, coraza_waf_t w2, char **er);
int coraza_free_waf(coraza_waf_t t);

/* Transaction Lifecycle */
coraza_transaction_t coraza_new_transaction(coraza_waf_t w);
coraza_transaction_t coraza_new_transaction_with_id(coraza_waf_t w, const char *id);
int coraza_free_transaction(coraza_transaction_t t);

/* Phase 0-1: Connection & Request Headers */
int coraza_process_connection(coraza_transaction_t t, const char *sourceAddress, int clientPort, const char *serverHost, int serverPort);
int coraza_process_uri(coraza_transaction_t t, const char *uri, const char *method, const char *proto);
int coraza_add_request_header(coraza_transaction_t t, const char *name, int name_len, const char *value, int value_len);
int coraza_add_request_headers(coraza_transaction_t t, const char *packed, int packed_len, int count);
int coraza_process_request_headers(coraza_transaction_t t);

/* Phase 2: Request Body */
int coraza_append_request_body(coraza_transaction_t t, const unsigned char *data, int length);
int coraza_process_request_body(coraza_transaction_t t);
int coraza_add_get_args(coraza_transaction_t t, const char *name, const char *value);
int coraza_request_body_from_file(coraza_transaction_t t, const char *file);
int coraza_update_status_code(coraza_transaction_t t, int code);

/* Phase 3-4: Response */
int coraza_add_response_header(coraza_transaction_t t, const char *name, int name_len, const char *value, int value_len);
int coraza_add_response_headers(coraza_transaction_t t, const char *packed, int packed_len, int count);
int coraza_process_response_headers(coraza_transaction_t t, int status, const char *proto);
int coraza_append_response_body(coraza_transaction_t t, const unsigned char *data, int length);
int coraza_is_response_body_processable(coraza_transaction_t t);
int coraza_process_response_body(coraza_transaction_t t);

/* Phase 5: Logging */
int coraza_process_logging(coraza_transaction_t t);

/* Intervention */
coraza_intervention_t *coraza_intervention(coraza_transaction_t t);
int coraza_free_intervention(coraza_intervention_t *it);

/* Matched Rule Inspection */
coraza_severity_t coraza_matched_rule_get_severity(coraza_matched_rule_t r);
int coraza_matched_rule_get_id(coraza_matched_rule_t r);
char *coraza_matched_rule_get_error_log(coraza_matched_rule_t r);

/* Memory Management */
void coraza_free_string(char *s);

#endif /* CORAZA_H */
