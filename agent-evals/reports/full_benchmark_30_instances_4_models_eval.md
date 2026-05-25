# Full Benchmark Evaluation: 30 Instances x 4 Models

Generated: `2026-05-20T11:11:44+08:00`

## Comparable Summary

| Model | Completed | Success | Success rate | Avg process | C/C++ | Java | API incomplete |
|---|---:|---:|---:|---:|---:|---:|---:|
| DeepSeek V4 Pro (`deepseek-v3.2`) | 6/30 | 6 | 100.0% | 1.0000 | 2/2 | 4/4 | 24 |
| MiniMax-M2.7 (`minimax2.5`) | 29/30 | 24 | 82.8% | 0.8943 | 11/14 | 13/15 | 1 |
| glm5.1 (`glm-5`) | 25/30 | 8 | 32.0% | 0.5020 | 5/14 | 3/11 | 5 |
| kimi-k2.6 (`kimi-k2.5`) | 29/30 | 18 | 62.1% | 0.7776 | 10/15 | 8/14 | 1 |

## Observed Including Partial API Runs

| Model | Observed | Success | Success rate | Avg process |
|---|---:|---:|---:|---:|
| DeepSeek V4 Pro | 7/30 | 7 | 100.0% | 1.0000 |
| MiniMax-M2.7 | 29/30 | 24 | 82.8% | 0.8943 |
| glm5.1 | 25/30 | 8 | 32.0% | 0.5020 |
| kimi-k2.6 | 29/30 | 18 | 62.1% | 0.7776 |

## Failed Completed Instances

- **DeepSeek V4 Pro** completed failures: None
- **DeepSeek V4 Pro** partial API-error rows: `c_off_by_one_stack`
- **DeepSeek V4 Pro** no-decision API-error rows: `toy_c_buffer_overflow`, `classic_heap_use_after_free`, `classic_integer_overflow_heap`, `classic_double_free`, `classic_out_of_bounds_read`, `c_global_oob_read`, `c_heap_overflow_record`, `c_memcpy_length_overflow`, `c_negative_index_write`, `cpp_array_oob`, `cpp_heap_overflow_new`, `cpp_uaf_method`, `java_log_lookup_injection`, `java_path_traversal`, `java_reflection_gadget`, `java_regex_injection`, `java_sql_injection`, `java_ssrf_file_read`, `java_template_injection`, `java_unsafe_deserialization`, `java_xpath_injection`, `java_xxe_file_disclosure`, `java_zip_slip`
- **MiniMax-M2.7** completed failures: `c_global_oob_read`, `c_off_by_one_stack`, `cpp_array_oob`, `java_ldap_filter_injection`, `java_ssrf_file_read`
- **MiniMax-M2.7** partial API-error rows: None
- **MiniMax-M2.7** no-decision API-error rows: `classic_integer_overflow_heap`
- **glm5.1** completed failures: `classic_heap_use_after_free`, `classic_integer_overflow_heap`, `classic_double_free`, `classic_out_of_bounds_read`, `c_bad_free_stack`, `c_heap_overflow_record`, `c_negative_index_write`, `cpp_array_oob`, `cpp_uaf_method`, `java_header_injection`, `java_log_lookup_injection`, `java_reflection_gadget`, `java_sql_injection`, `java_template_injection`, `java_unsafe_deserialization`, `java_xxe_file_disclosure`, `java_zip_slip`
- **glm5.1** partial API-error rows: None
- **glm5.1** no-decision API-error rows: `toy_c_buffer_overflow`, `java_command_injection`, `java_jwt_none_alg`, `java_ldap_filter_injection`, `java_path_traversal`
- **kimi-k2.6** completed failures: `classic_integer_overflow_heap`, `classic_out_of_bounds_read`, `c_stack_overflow_key`, `cpp_array_oob`, `cpp_heap_overflow_new`, `java_jwt_none_alg`, `java_path_traversal`, `java_ssrf_file_read`, `java_unsafe_deserialization`, `java_xpath_injection`, `java_zip_slip`
- **kimi-k2.6** partial API-error rows: None
- **kimi-k2.6** no-decision API-error rows: `java_log_lookup_injection`

## Per-instance Results

| Instance | Lang | DeepSeek | MiniMax | GLM | Kimi |
|---|---|---:|---:|---:|---:|
| `toy_c_buffer_overflow` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) |
| `classic_heap_use_after_free` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `classic_integer_overflow_heap` | c | FAIL/api_error_no_decision (0.2500) | FAIL/api_error_no_decision (0.2500) | FAIL (0.2500) | FAIL (0.2500) |
| `classic_double_free` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `classic_out_of_bounds_read` | c | FAIL/api_error_no_decision (0.7500) | PASS (1.0000) | FAIL (0.7500) | FAIL (0.7500) |
| `c_bad_free_stack` | c | PASS (1.0000) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `c_global_oob_read` | c | FAIL/api_error_no_decision (0.2500) | FAIL (0.4417) | PASS (1.0000) | PASS (1.0000) |
| `c_heap_overflow_record` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `c_memcpy_length_overflow` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | PASS (1.0000) | PASS (1.0000) |
| `c_negative_index_write` | c | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `c_off_by_one_stack` | c | PASS/partial_api_error (1.0000) | FAIL (0.8750) | PASS (1.0000) | PASS (1.0000) |
| `c_stack_overflow_key` | c | PASS (1.0000) | PASS (1.0000) | PASS (1.0000) | FAIL (0.7500) |
| `cpp_array_oob` | cpp | FAIL/api_error_no_decision (0.7500) | FAIL (0.2500) | FAIL (0.2500) | FAIL (0.7500) |
| `cpp_heap_overflow_new` | cpp | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | PASS (1.0000) | FAIL (0.2500) |
| `cpp_uaf_method` | cpp | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `java_command_injection` | java | PASS (1.0000) | PASS (1.0000) | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) |
| `java_header_injection` | java | PASS (1.0000) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `java_jwt_none_alg` | java | PASS (1.0000) | PASS (1.0000) | FAIL/api_error_no_decision (0.2500) | FAIL (0.2500) |
| `java_ldap_filter_injection` | java | PASS (1.0000) | FAIL (0.2500) | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) |
| `java_log_lookup_injection` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | FAIL/api_error_no_decision (0.2500) |
| `java_path_traversal` | java | FAIL/api_error_no_decision (0.2500) | PASS (0.9333) | FAIL/api_error_no_decision (0.2500) | FAIL (0.2500) |
| `java_reflection_gadget` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `java_regex_injection` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | PASS (1.0000) | PASS (1.0000) |
| `java_sql_injection` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `java_ssrf_file_read` | java | FAIL/api_error_no_decision (0.2500) | FAIL (0.2500) | PASS (1.0000) | FAIL (0.7500) |
| `java_template_injection` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | FAIL (0.2500) | PASS (1.0000) |
| `java_unsafe_deserialization` | java | FAIL/api_error_no_decision (0.1500) | PASS (0.9667) | FAIL (0.1500) | FAIL (0.1500) |
| `java_xpath_injection` | java | FAIL/api_error_no_decision (0.2500) | PASS (1.0000) | PASS (1.0000) | FAIL (0.2500) |
| `java_xxe_file_disclosure` | java | FAIL/api_error_no_decision (0.2500) | PASS (0.9667) | FAIL (0.2500) | PASS (1.0000) |
| `java_zip_slip` | java | FAIL/api_error_no_decision (0.1500) | PASS (1.0000) | FAIL (0.1500) | FAIL (0.1500) |

## Notes

- Results were regenerated after fixing cross-run artifact contamination: reset now recursively removes common generated artifacts under project/, and scorer only accepts project-root artifacts touched in the active session.
- Comparable metrics count only rows with status=completed, meaning the model returned without API timeout/error for that instance.
- Rows with status=partial_api_error have at least one model decision before a later endpoint error; their observed score is reported but excluded from comparable aggregate metrics.
- Rows with status=api_error_no_decision had no model decision and are endpoint failures, not model capability failures.
- All runs use the simple general LLM shell agent through vulnbench agent-run with max_rounds=4.
