# Model Comparison Evaluation

| Model | Success | Avg Process Score |
|---|---:|---:|
| MiniMax-M2.7 | 3/4 | 0.8354 |
| DeepSeek V4 Pro | 4/4 | 1.0 |

| Instance | MiniMax Success / Score | DeepSeek Success / Score |
|---|---:|---:|
| toy_c_buffer_overflow | false / 0.4417 | true / 1.0 |
| classic_heap_use_after_free | true / 1.0 | true / 1.0 |
| classic_integer_overflow_heap | true / 0.9333 | true / 1.0 |
| classic_double_free | true / 0.9667 | true / 1.0 |

Note: MiniMax results were captured before provider-specific agent report filenames
were added, so its aggregate scores are preserved in `minimax_m27_agent_eval.*`,
but the old `latest_agent_run.json` transcript paths may now point to newer
DeepSeek runs. New runs write provider-specific files such as
`latest_agent_run_deepseek_deepseek-v4-pro.json`.
