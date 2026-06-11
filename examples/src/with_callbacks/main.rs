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

//! Callbacks example using the Coraza WAF.
//!
//! This example demonstrates:
//! - Registering a debug log callback to capture WAF debug messages
//! - Registering an error callback to capture matched rules
//! - Processing a request that triggers rules
//! - Inspecting the matched rule details

use coraza::{LogLevel, WafConfig};

fn main() {
    // Create a WAF with callbacks
    let waf = WafConfig::new()
        .expect("failed to create WAF config")
        .with_directives(
            r#"
            SecRuleEngine On
            SecRule REMOTE_ADDR "127.0.0.1" \
                "id:1,phase:1,deny,log,msg:'Localhost blocked',status:403"
            SecRule ARGS "@rx <script>" \
                "id:2,phase:1,deny,log,msg:'XSS attack detected',status:403"
        "#,
        )
        // Debug log callback - called for each debug message
        .with_debug_log_callback(|level, msg, fields| match level {
            LogLevel::Error => eprintln!("[ERROR] {msg} {fields}"),
            LogLevel::Warn => eprintln!("[WARN] {msg} {fields}"),
            LogLevel::Info => println!("[INFO] {msg} {fields}"),
            LogLevel::Debug => println!("[DEBUG] {msg} {fields}"),
            LogLevel::Trace => println!("[TRACE] {msg} {fields}"),
            LogLevel::Unknown => println!("[UNKNOWN] {msg} {fields}"),
        })
        // Error callback - called when a rule matches
        .with_error_callback(|rule| {
            println!(
                "Rule matched: id={}, severity={}, message={}",
                rule.rule_id, rule.severity, rule.message
            );
        })
        .build()
        .expect("failed to build WAF");

    println!("WAF created with {} rules", waf.rules_count());

    // Test 1: Request from localhost (should trigger rule 1)
    println!("\n--- Test 1: Localhost request ---");
    let mut tx = waf.new_transaction();
    tx.process_connection("127.0.0.1", 8080, "localhost", 80)
        .unwrap();
    tx.process_uri("/test", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "localhost");
    let _ = tx.process_request_headers();
    tx.process_logging();

    if let Some(intervention) = tx.intervention() {
        println!("Intervention: status={}", intervention.status);
    }

    // Test 2: Request with XSS in args (should trigger rule 2)
    println!("\n--- Test 2: XSS attack request ---");
    let mut tx = waf.new_transaction();
    tx.process_connection("10.0.0.1", 12345, "localhost", 80)
        .unwrap();
    tx.add_get_argument("input", "<script>alert('xss')</script>");
    tx.process_uri(
        "/search?input=<script>alert('xss')</script>",
        "GET",
        "HTTP/1.1",
    )
    .unwrap();
    tx.add_request_header("Host", "localhost");
    let _ = tx.process_request_headers();
    tx.process_logging();

    if let Some(intervention) = tx.intervention() {
        println!("Intervention: status={}", intervention.status);
    }

    // Test 3: Safe request (should not trigger any rules)
    println!("\n--- Test 3: Safe request ---");
    let mut tx = waf.new_transaction();
    tx.process_connection("10.0.0.1", 12345, "localhost", 80)
        .unwrap();
    tx.add_get_argument("input", "hello world");
    tx.process_uri("/search?input=hello+world", "GET", "HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "localhost");
    tx.process_request_headers().unwrap();
    tx.process_logging();

    match tx.intervention() {
        Some(intervention) => {
            println!("Intervention: status={}", intervention.status);
        }
        None => {
            println!("No intervention - request allowed");
        }
    }
}
