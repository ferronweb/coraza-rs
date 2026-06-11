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

//! Simple GET request example using the Coraza WAF.
//!
//! This example demonstrates:
//! - Creating a WAF with DetectionOnly mode
//! - Processing a complete HTTP request through all phases
//! - Checking for interventions after processing

use coraza::WafConfig;

fn main() {
    // Create a WAF in DetectionOnly mode (no blocking)
    let waf = WafConfig::new()
        .expect("failed to create WAF config")
        .with_directives("SecRuleEngine DetectionOnly")
        .build()
        .expect("failed to build WAF");

    println!("WAF created with {} rules", waf.rules_count());

    // Create a transaction for a new request
    let mut tx = waf.new_transaction();

    // Phase 0: Process connection and URI
    tx.process_connection("127.0.0.1", 8080, "localhost", 80)
        .expect("failed to process connection");
    tx.process_uri("/api/users", "GET", "HTTP/1.1")
        .expect("failed to process URI");

    // Phase 1: Add request headers and process them
    tx.add_request_header("Host", "localhost");
    tx.add_request_header("User-Agent", "example-agent");
    tx.add_request_header("Accept", "application/json");
    tx.process_request_headers()
        .expect("failed to process request headers");

    // Phase 2: No request body for GET

    // Phase 3: Process response headers
    tx.process_response_headers(200, "HTTP/1.1")
        .expect("failed to process response headers");

    // Phase 4: Process response body
    tx.process_response_body()
        .expect("failed to process response body");

    // Phase 5: Process logging
    tx.process_logging();

    // Check for interventions
    match tx.intervention() {
        Some(intervention) => {
            println!(
                "Intervention: action={}, status={}",
                intervention.action, intervention.status
            );
        }
        None => {
            println!("No intervention - request allowed");
        }
    }
}
