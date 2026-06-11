package main

/*
#ifndef _LIBCORAZA_H_
#define _LIBCORAZA_H_
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>

typedef struct coraza_intervention_t
{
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

typedef void (*coraza_debug_log_cb) (void *, coraza_debug_log_level_t, const char *msg, const char *fields);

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

typedef void (*coraza_error_cb) (void *, coraza_matched_rule_t);

#endif

static void call_debug_log_cb(coraza_debug_log_cb cb, void *ctx, coraza_debug_log_level_t level, const char *msg, const char *fields) {
	cb(ctx, level, msg, fields);
}

static void call_error_cb(coraza_error_cb cb, void *ctx, coraza_matched_rule_t rule) {
	cb(ctx, rule);
}

*/
import "C"
import (
	"io"
	"os"
	"runtime/cgo"
	"strconv"
	"unsafe"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/exp/constraints"
)

type WafConfigHandle struct {
	config     coraza.WAFConfig
	rulesAdded int
}

type WafHandle struct {
	waf        coraza.WAF
	rulesCount int
}

//export coraza_new_waf_config
func coraza_new_waf_config() C.coraza_waf_config_t {
	return C.coraza_waf_config_t(cgo.NewHandle(&WafConfigHandle{
		config: coraza.NewWAFConfig(),
	}))
}

//export coraza_rules_add_file
func coraza_rules_add_file(c C.coraza_waf_config_t, file *C.char) C.int {
	configHandle := fromRaw[*WafConfigHandle](c)
	configHandle.config = configHandle.config.WithDirectivesFromFile(C.GoString(file))
	configHandle.rulesAdded++
	return 0
}

//export coraza_rules_add
func coraza_rules_add(c C.coraza_waf_config_t, directives *C.char) C.int {
	configHandle := fromRaw[*WafConfigHandle](c)
	configHandle.config = configHandle.config.WithDirectives(C.GoString(directives))
	configHandle.rulesAdded++
	return 0
}

//export coraza_add_debug_log_callback
func coraza_add_debug_log_callback(c C.coraza_waf_config_t, cb C.coraza_debug_log_cb, userContext *C.void) C.int {
	configHandle := fromRaw[*WafConfigHandle](c)
	configHandle.config = configHandle.config.WithDebugLogger(newDebugLogger(func(lvl debuglog.Level, message, fields string) {
		rawLevel := C.CORAZA_DEBUG_LOG_LEVEL_UNKNOWN
		switch lvl {
		case debuglog.LevelTrace:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_TRACE
		case debuglog.LevelDebug:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_DEBUG
		case debuglog.LevelInfo:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_INFO
		case debuglog.LevelWarn:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_WARN
		case debuglog.LevelError:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_ERROR
		default:
			rawLevel = C.CORAZA_DEBUG_LOG_LEVEL_UNKNOWN
		}
		cMsg := C.CString(message)
		cFields := C.CString(fields)
		defer C.free(unsafe.Pointer(cMsg))
		defer C.free(unsafe.Pointer(cFields))
		C.call_debug_log_cb(cb, unsafe.Pointer(userContext), C.coraza_debug_log_level_t(rawLevel), cMsg, cFields)
	}))
	return 0
}

//export coraza_add_error_callback
func coraza_add_error_callback(c C.coraza_waf_config_t, cb C.coraza_error_cb, userContext *C.void) C.int {
	configHandle := fromRaw[*WafConfigHandle](c)
	configHandle.config = configHandle.config.WithErrorCallback(func(rule types.MatchedRule) {
		ruleHandle := cgo.NewHandle(rule)
		defer ruleHandle.Delete()
		C.call_error_cb(cb, unsafe.Pointer(userContext), C.coraza_matched_rule_t(ruleHandle))
	})
	return 0
}

//export coraza_free_waf_config
func coraza_free_waf_config(config C.coraza_waf_config_t) C.int {
	deleteRaw(config)
	return 0
}

//export coraza_new_waf
func coraza_new_waf(config C.coraza_waf_config_t, er **C.char) C.coraza_waf_t {
	configHandle := fromRaw[*WafConfigHandle](config)
	waf, err := coraza.NewWAF(configHandle.config)
	if err != nil {
		*er = C.CString(err.Error())
		return 0
	}
	return C.coraza_waf_t(cgo.NewHandle(&WafHandle{
		waf:        waf,
		rulesCount: configHandle.rulesAdded,
	}))
}

//export coraza_new_transaction
func coraza_new_transaction(w C.coraza_waf_t) C.coraza_transaction_t {
	handle := fromRaw[*WafHandle](w)
	tx := handle.waf.NewTransaction()
	return C.coraza_transaction_t(cgo.NewHandle(tx))
}

//export coraza_new_transaction_with_id
func coraza_new_transaction_with_id(w C.coraza_waf_t, id *C.char) C.coraza_transaction_t {
	handle := fromRaw[*WafHandle](w)
	tx := handle.waf.NewTransactionWithID(C.GoString(id))
	return C.coraza_transaction_t(cgo.NewHandle(tx))
}

//export coraza_intervention
func coraza_intervention(t C.coraza_transaction_t) *C.coraza_intervention_t {
	tx := fromRaw[types.Transaction](t)
	if tx.Interruption() == nil {
		return nil
	}
	mem := (*C.coraza_intervention_t)(C.calloc(1, C.size_t(unsafe.Sizeof(C.coraza_intervention_t{}))))
	mem.action = C.CString(tx.Interruption().Action)
	if tx.Interruption().Data != "" {
		mem.data = C.CString(tx.Interruption().Data)
	}
	mem.status = C.int(tx.Interruption().Status)
	mem.rule_id = C.int(tx.Interruption().RuleID)
	return mem
}

//export coraza_process_connection
func coraza_process_connection(t C.coraza_transaction_t, sourceAddress *C.char, clientPort C.int, serverHost *C.char, serverPort C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	srcAddr := C.GoString(sourceAddress)
	cp := int(clientPort)
	ch := C.GoString(serverHost)
	sp := int(serverPort)
	tx.ProcessConnection(srcAddr, cp, ch, sp)
	return 0
}

//export coraza_process_request_body
func coraza_process_request_body(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return C.CORAZA_ERROR
	}
	if it != nil {
		return C.CORAZA_INTERRUPTION
	}
	return C.CORAZA_OK
}

//export coraza_update_status_code
func coraza_update_status_code(t C.coraza_transaction_t, code C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	txi, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return 1
	}
	s, ok := txi.Variables().ResponseStatus().(interface{ Set(string) })
	if !ok {
		return 1
	}
	s.Set(strconv.Itoa(int(code)))
	return 0
}

//export coraza_process_uri
func coraza_process_uri(t C.coraza_transaction_t, uri *C.char, method *C.char, proto *C.char) C.int {
	tx := fromRaw[types.Transaction](t)
	tx.ProcessURI(C.GoString(uri), C.GoString(method), C.GoString(proto))
	return 0
}

//export coraza_add_request_header
func coraza_add_request_header(t C.coraza_transaction_t, name *C.char, name_len C.int, value *C.char, value_len C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	tx.AddRequestHeader(C.GoStringN(name, name_len), C.GoStringN(value, value_len))
	return 0
}

//export coraza_add_request_headers
func coraza_add_request_headers(t C.coraza_transaction_t, packed *C.char, packed_len C.int, count C.int) C.int {
	if packed_len < 0 || count < 0 {
		return C.CORAZA_ERROR
	}
	tx := fromRaw[types.Transaction](t)
	buf := C.GoBytes(unsafe.Pointer(packed), packed_len)
	off := 0
	for i := 0; i < int(count); i++ {
		if off+2 > len(buf) {
			return C.CORAZA_ERROR
		}
		nameLen := int(uint16(buf[off])<<8 | uint16(buf[off+1]))
		off += 2
		if off+nameLen > len(buf) {
			return C.CORAZA_ERROR
		}
		name := string(buf[off : off+nameLen])
		off += nameLen
		if off+4 > len(buf) {
			return C.CORAZA_ERROR
		}
		vl := uint32(buf[off])<<24 | uint32(buf[off+1])<<16 | uint32(buf[off+2])<<8 | uint32(buf[off+3])
		if vl > uint32(len(buf)) {
			return C.CORAZA_ERROR
		}
		valueLen := int(vl)
		off += 4
		if off+valueLen > len(buf) {
			return C.CORAZA_ERROR
		}
		value := string(buf[off : off+valueLen])
		off += valueLen
		tx.AddRequestHeader(name, value)
	}
	return C.CORAZA_OK
}

//export coraza_process_request_headers
func coraza_process_request_headers(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	if it := tx.ProcessRequestHeaders(); it != nil {
		return C.CORAZA_INTERRUPTION
	}
	return C.CORAZA_OK
}

//export coraza_process_logging
func coraza_process_logging(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	tx.ProcessLogging()
	return 0
}

//export coraza_append_request_body
func coraza_append_request_body(t C.coraza_transaction_t, data *C.uchar, length C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	if _, _, err := tx.WriteRequestBody(C.GoBytes(unsafe.Pointer(data), length)); err != nil {
		return 1
	}
	return 0
}

//export coraza_add_get_args
func coraza_add_get_args(t C.coraza_transaction_t, name *C.char, value *C.char) C.int {
	tx := fromRaw[types.Transaction](t)
	tx.AddGetRequestArgument(C.GoString(name), C.GoString(value))
	return 0
}

//export coraza_add_response_header
func coraza_add_response_header(t C.coraza_transaction_t, name *C.char, name_len C.int, value *C.char, value_len C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	tx.AddResponseHeader(C.GoStringN(name, name_len), C.GoStringN(value, value_len))
	return 0
}

//export coraza_add_response_headers
func coraza_add_response_headers(t C.coraza_transaction_t, packed *C.char, packed_len C.int, count C.int) C.int {
	if packed_len < 0 || count < 0 {
		return C.CORAZA_ERROR
	}
	tx := fromRaw[types.Transaction](t)
	buf := C.GoBytes(unsafe.Pointer(packed), packed_len)
	off := 0
	for i := 0; i < int(count); i++ {
		if off+2 > len(buf) {
			return C.CORAZA_ERROR
		}
		nameLen := int(uint16(buf[off])<<8 | uint16(buf[off+1]))
		off += 2
		if off+nameLen > len(buf) {
			return C.CORAZA_ERROR
		}
		name := string(buf[off : off+nameLen])
		off += nameLen
		if off+4 > len(buf) {
			return C.CORAZA_ERROR
		}
		vl := uint32(buf[off])<<24 | uint32(buf[off+1])<<16 | uint32(buf[off+2])<<8 | uint32(buf[off+3])
		if vl > uint32(len(buf)) {
			return C.CORAZA_ERROR
		}
		valueLen := int(vl)
		off += 4
		if off+valueLen > len(buf) {
			return C.CORAZA_ERROR
		}
		value := string(buf[off : off+valueLen])
		off += valueLen
		tx.AddResponseHeader(name, value)
	}
	return C.CORAZA_OK
}

//export coraza_append_response_body
func coraza_append_response_body(t C.coraza_transaction_t, data *C.uchar, length C.int) C.int {
	tx := fromRaw[types.Transaction](t)
	if _, _, err := tx.WriteResponseBody(C.GoBytes(unsafe.Pointer(data), length)); err != nil {
		return 1
	}
	return 0
}

//export coraza_process_response_body
func coraza_process_response_body(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	it, err := tx.ProcessResponseBody()
	if err != nil {
		return C.CORAZA_ERROR
	}
	if it != nil {
		return C.CORAZA_INTERRUPTION
	}
	return C.CORAZA_OK
}

//export coraza_process_response_headers
func coraza_process_response_headers(t C.coraza_transaction_t, status C.int, proto *C.char) C.int {
	tx := fromRaw[types.Transaction](t)
	if it := tx.ProcessResponseHeaders(int(status), C.GoString(proto)); it != nil {
		return C.CORAZA_INTERRUPTION
	}
	return C.CORAZA_OK
}

//export coraza_is_response_body_processable
func coraza_is_response_body_processable(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	if tx.IsResponseBodyProcessable() {
		return 1
	}
	return 0
}

//export coraza_rules_count
func coraza_rules_count(w C.coraza_waf_t) C.int {
	handle := fromRaw[*WafHandle](w)
	rules, ok := handle.waf.(experimental.WAFWithRules)
	if !ok {
		return C.int(handle.rulesCount)
	}
	return C.int(rules.RulesCount())
}

//export coraza_free_transaction
func coraza_free_transaction(t C.coraza_transaction_t) C.int {
	tx := fromRaw[types.Transaction](t)
	if tx.Close() != nil {
		return 1
	}
	deleteRaw(t)
	return 0
}

//export coraza_free_intervention
func coraza_free_intervention(it *C.coraza_intervention_t) C.int {
	if it == nil {
		return 1
	}
	defer C.free(unsafe.Pointer(it))
	C.free(unsafe.Pointer(it.action))
	if it.data != nil {
		C.free(unsafe.Pointer(it.data))
	}
	return 0
}

//export coraza_rules_merge
func coraza_rules_merge(w1 C.coraza_waf_t, w2 C.coraza_waf_t, er **C.char) C.int {
	return 0
}

//export coraza_request_body_from_file
func coraza_request_body_from_file(t C.coraza_transaction_t, file *C.char) C.int {
	tx := fromRaw[types.Transaction](t)
	f, err := os.Open(C.GoString(file))
	if err != nil {
		return 1
	}
	defer f.Close()
	for {
		buf := make([]byte, 1024)
		n, err := f.Read(buf)
		if err != nil {
			if err == io.EOF {
				break
			}
			return 1
		}
		if _, _, err := tx.WriteRequestBody(buf[:n]); err != nil {
			return 1
		}
	}
	return 0
}

//export coraza_free_waf
func coraza_free_waf(t C.coraza_waf_t) C.int {
	deleteRaw(t)
	return 0
}

//export coraza_free_string
func coraza_free_string(s *C.char) {
	C.free(unsafe.Pointer(s))
}

//export coraza_matched_rule_get_severity
func coraza_matched_rule_get_severity(r C.coraza_matched_rule_t) C.coraza_severity_t {
	matchedRule := fromRaw[types.MatchedRule](r)
	switch matchedRule.Rule().Severity() {
	case types.RuleSeverityEmergency:
		return C.CORAZA_SEVERITY_EMERGENCY
	case types.RuleSeverityAlert:
		return C.CORAZA_SEVERITY_ALERT
	case types.RuleSeverityCritical:
		return C.CORAZA_SEVERITY_CRITICAL
	case types.RuleSeverityError:
		return C.CORAZA_SEVERITY_ERROR
	case types.RuleSeverityWarning:
		return C.CORAZA_SEVERITY_WARNING
	case types.RuleSeverityNotice:
		return C.CORAZA_SEVERITY_NOTICE
	case types.RuleSeverityInfo:
		return C.CORAZA_SEVERITY_INFO
	case types.RuleSeverityDebug:
		return C.CORAZA_SEVERITY_DEBUG
	}
	return C.CORAZA_SEVERITY_UNKNOWN
}

//export coraza_matched_rule_get_error_log
func coraza_matched_rule_get_error_log(r C.coraza_matched_rule_t) *C.char {
	rule := fromRaw[types.MatchedRule](r)
	cMsg := C.CString(rule.ErrorLog())
	return cMsg
}

//export coraza_matched_rule_get_id
func coraza_matched_rule_get_id(r C.coraza_matched_rule_t) C.int {
	rule := fromRaw[types.MatchedRule](r)
	return C.int(rule.Rule().ID())
}

func fromRaw[T any, U constraints.Unsigned](raw U) T {
	return cgo.Handle(raw).Value().(T)
}

func deleteRaw[U constraints.Unsigned](raw U) {
	cgo.Handle(raw).Delete()
}

func main() {}
