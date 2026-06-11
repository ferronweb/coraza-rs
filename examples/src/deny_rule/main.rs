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

//! Deny rule example using the Coraza WAF.
//!
//! This example demonstrates:
//! - Creating a WAF with a deny rule that blocks specific IPs
//! - Processing a request that triggers the rule
//! - Handling the intervention (403 Forbidden)

use coraza::WafConfig;

fn main() {
    // Create a WAF that blocks requests from 127.0.0.1
    let waf = WafConfig::new()
        .expect("failed to create WAF config")
        .with_directives(
            r#"
            SecRuleEngine On
            SecRule REMOTE_ADDR "127.0.0.1" \
                "id:1,phase:1,deny,log,status:403,msg:'Localhost blocked'"
        "#,
        )
        .build()
        .expect("failed to build WAF");

    println!("WAF created with {} rules", waf.rules_count());

    // Create a transaction
    let mut tx = waf.new_transaction();

    // Process a request from localhost (should be blocked)
    tx.process_connection("127.0.0.1", 8080, "localhost", 80)
        .expect("failed to process connection");
    tx.process_uri("/admin", "GET", "HTTP/1.1")
        .expect("failed to process URI");
    tx.add_request_header("Host", "localhost");

    // Process request headers - this will trigger the deny rule
    let result = tx.process_request_headers();
    if result.is_err() {
        println!("Request interrupted by rule");
    }

    tx.process_logging();

    // Check the intervention
    match tx.intervention() {
        Some(intervention) => {
            println!("Blocked with status: {}", intervention.status);
            println!("Action: {}", intervention.action);
            if let Some(data) = &intervention.data {
                println!("Data: {}", data);
            }
            println!("Rule ID: {}", intervention.rule_id);
            println!("Is disruptive: {}", intervention.is_disruptive());
        }
        None => {
            println!("No intervention - request allowed");
        }
    }
}
