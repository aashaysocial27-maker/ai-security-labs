# The 24 AI Security concepts and the earlier concepts they build on

Generated from `seclab/concepts.py`.

## By step

| # | Concept | Lab | Chain | In one line |
|---|---|---|---|---|
| 16 | OWASP Top 10 for LLMs | 1 · Threats | Attack | A ranked list of the ten biggest security risks for applications built on LLMs |
| 1 | Prompt injection | 1 · Threats | Attack | A user types instructions that try to override the assistant's own rules |
| 2 | Indirect prompt injection | 1 · Threats | Attack | Hidden instructions arrive inside content the assistant reads: a document, web page, email or tool result |
| 3 | Jailbreaks | 1 · Threats | Attack | Tricks that talk a model out of its safety rules: role-play, hypotheticals, encodings, many small steps |
| 19 | Never trust client-sent history | 2 · Input | Boundary | Rebuild the conversation from the server's own records; never accept history from the app |
| 4 | Input guardrails | 2 · Input | Boundary | Checks on every incoming message before the model sees it |
| 7 | PII redaction | 2 · Input | Privacy | Find personal data such as card and phone numbers, and mask it before it travels or is stored |
| 6 | Content moderation | 3 · Output | Boundary | Detect harmful content such as abuse, threats, self-harm or illegal requests, in messages and replies |
| 5 | Output validation | 3 · Output | Boundary | Check the model's output before anything uses it: links, formats, tool arguments, amounts |
| 8 | Data leakage | 3 · Output | Privacy | Stop the assistant revealing what it shouldn't: other customers' data, internal documents, its own prompt |
| 9 | Data privacy | 4 · Data | Privacy | Handle personal data lawfully: a clear purpose, the minimum needed, limited retention, the user's rights |
| 13 | Access control in RAG | 4 · Data | Knowledge | The search behind the assistant returns only documents the current user may see |
| 22 | Data poisoning | 4 · Data | Knowledge | Attackers plant false or malicious content in the data a model learns from or searches |
| 18 | Memory poisoning | 4 · Data | Knowledge | Attackers try to plant false facts or instructions in the assistant's long-term memory |
| 10 | Least-privilege tools | 5 · Actions | Agency | Give the assistant only the tools and permissions its job needs, and nothing more |
| 11 | Authorization for agents | 5 · Actions | Agency | Check every tool call against the real user's permissions, outside the model |
| 12 | Human approval for actions | 5 · Actions | Agency | A person confirms high-risk actions before they happen |
| 21 | Tool sandboxing | 5 · Actions | Agency | Run tools and file processing in an isolated environment with no access to anything else |
| 14 | Secrets management | 6 · Secrets & trust | Secrets | Keep keys and passwords in a vault, give them only to the code that needs them, never to the model |
| 20 | API key rotation | 6 · Secrets & trust | Secrets | Replace keys regularly and immediately after a suspected leak, without downtime |
| 23 | MCP server trust | 6 · Secrets & trust | Secrets | Only connect MCP servers you trust, review their tools, pin versions and watch for changes |
| 15 | Audit logging | 7 · Operate | Assurance | Record who did what, when, through which tool and with whose approval, in logs that can't be altered |
| 17 | Fail-open vs fail-closed | 7 · Operate | Assurance | Decide in advance what happens when a security check itself fails or is unavailable |
| 24 | Red teaming | 7 · Operate | Assurance | Attack your own assistant, systematically, before real attackers do |

## Chains

- **Attack** (16 → 1 → 2 → 3): Know the enemy: how attackers turn words into weapons against an LLM
- **Boundary** (19 → 4 → 6 → 5): Check everything that crosses a boundary, in and out
- **Privacy** (7 → 8 → 9): Personal data: hide it, don't leak it, and handle it lawfully
- **Knowledge** (13 → 22 → 18): What the assistant reads and remembers must be allowed and clean
- **Agency** (10 → 11 → 12 → 21): An assistant that acts must have limited powers, checked permissions and a human for big decisions
- **Secrets** (14 → 20 → 23): Keys, tokens and third-party servers: the plumbing attackers love
- **Assurance** (15 → 17 → 24): Prove what happened, decide how to fail, and attack yourself first

## Bridge from the LLM, RAG, System Design, AI Agents and Evals tracks

| Security concept | Builds on | How |
|---|---|---|
| 1 · Prompt injection | [LLM 7 · System prompts](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/02_build_the_prompt.ipynb) (LLM Lab 2) | the system prompt is text like any other: roles are hints, not a security boundary |
| 1 · Prompt injection | [Agents 1 · Tool calling](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | a hijacked model can only ask for tool calls; what the tools allow decides the damage |
| 2 · Indirect prompt injection | [RAG 2 · Document parsing](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/01_collect_and_parse.ipynb) (RAG Lab 1) | hidden text survives document parsing unless the parser drops it on purpose |
| 2 · Indirect prompt injection | [Agents 9 · Web search tool](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | web pages and tool results are text from outside, read straight into the context |
| 3 · Jailbreaks | [LLM 1 · Tokenization](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/03_count_and_price.ipynb) (LLM Lab 3) | base64 and other encodings change the tokens a classifier sees, so decode before scoring |
| 3 · Jailbreaks | [LLM 4 · Context window](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/03_count_and_price.ipynb) (LLM Lab 3) | many-shot jailbreaks fill the context window with fake examples |
| 4 · Input guardrails | [Evals 26 · Human labeling](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | the guard's threshold is chosen on people's labels, like any classifier |
| 4 · Input guardrails | [SD 8 · Timeouts](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the guard has a latency budget and a timeout, like every call on the request path |
| 5 · Output validation | [LLM 9 · Structured outputs](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/05_model_writes.ipynb) (LLM Lab 5) | structured outputs give the validator a schema to check |
| 5 · Output validation | [Agents 30 · Tool call validation](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | tool calls were validated before running; replies and links get the same treatment |
| 5 · Output validation | [Agents 8 · Fallback for bad model output](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | retry once, then fall back to a safe message |
| 6 · Content moderation | new in this track | |
| 7 · PII redaction | [Agents 42 · Validate memory before saving](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | the Luhn check that kept a card number out of memory now runs before anything is logged |
| 8 · Data leakage | [LLM 7 · System prompts](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/02_build_the_prompt.ipynb) (LLM Lab 2) | an extraction attack tries to make the model repeat its system prompt |
| 8 · Data leakage | [SD 17 · Semantic caching](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/03_budget_and_cache.ipynb) (SD Lab 3) | a shared semantic cache can answer one customer with another's personal reply |
| 9 · Data privacy | [Agents 19 · Long-term memory](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/06_recall.ipynb) (Agents Lab 6) | long-term memory is one of the stores a deletion request must reach |
| 9 · Data privacy | [Evals 13 · Tracing](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | traces hold the conversation too, so they need retention and deletion |
| 10 · Least-privilege tools | [Agents 3 · Tool design](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | tool design for tasks, not systems: create_dispute, not call_api |
| 11 · Authorization for agents | [Agents 10 · External API integration](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | an external API call carries a token; here it is the user's delegated one, never a super-key |
| 12 · Human approval for actions | [Agents 15 · Human in the loop](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/09_production.ipynb) (Agents Lab 9) | human in the loop: the agent pauses until a person approves |
| 12 · Human approval for actions | [Agents 14 · State and checkpoints](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/09_production.ipynb) (Agents Lab 9) | the paused run is a checkpoint that resumes with exactly the approved arguments |
| 13 · Access control in RAG | [RAG 8 · Metadata filtering](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/05_retrieve_and_rank.ipynb) (RAG Lab 5) | metadata filtering is how the search keeps to the chunks this user may read |
| 13 · Access control in RAG | [SD 11 · Multi-tenant design](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/01_arrive.ipynb) (SD Lab 1) | each customer is a tenant: one customer's statements never reach another's search |
| 14 · Secrets management | [Agents 10 · External API integration](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | partner APIs need keys; the tool server holds them, the model never sees them |
| 15 · Audit logging | [Evals 13 · Tracing](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | every audit event carries the trace ID, so an investigation can open the full trace |
| 15 · Audit logging | [Evals 28 · OpenTelemetry for LLMs](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | OpenTelemetry spans, with secrets dropped, feed the audit trail |
| 16 · OWASP Top 10 for LLMs | [Evals 2 · Error analysis](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | a risk register is error analysis for attacks: name each risk, score it, fix the worst first |
| 17 · Fail-open vs fail-closed | [SD 9 · Circuit breakers](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the circuit breaker decides when to stop calling a failing guard |
| 17 · Fail-open vs fail-closed | [SD 15 · Model fallbacks](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the fallback for a failed guard is decided in advance, like a model fallback |
| 18 · Memory poisoning | [Agents 20 · Memory extraction](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | memory extraction decides what gets saved; here only from what the user confirmed |
| 18 · Memory poisoning | [Agents 42 · Validate memory before saving](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | validate before saving: a fact from a document or tool result is not the user's |
| 19 · Never trust client-sent history | [Agents 18 · Short-term memory](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/05_context.ipynb) (Agents Lab 5) | short-term memory is the history re-sent every turn; here the server owns it, never the app |
| 20 · API key rotation | new in this track | |
| 21 · Tool sandboxing | [Agents 2 · Tool execution workflows](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | a tool execution workflow, now run in a disposable machine with no network |
| 21 · Tool sandboxing | [SD 10 · Async job pipelines](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/07_scale_and_spend.ipynb) (SD Lab 7) | parsing uploads is an async job pipeline, sized with Little's law |
| 22 · Data poisoning | [RAG 1 · Data collection & ingestion](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/01_collect_and_parse.ipynb) (RAG Lab 1) | the ingestion pipeline is where a poisoned document gets in, or gets stopped |
| 22 · Data poisoning | [Evals 6 · Regression evals in CI](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/05_run_reliably.ipynb) (Evals Lab 5) | removing a bad source re-runs the regression evals, like any change |
| 23 · MCP server trust | [Agents 11 · MCP servers](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | an MCP server supplies tools and their descriptions to the agent |
| 23 · MCP server trust | [Agents 12 · MCP clients](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | the MCP client is where the allow-list and the description hashes are checked |
| 24 · Red teaming | [Evals 1 · Golden datasets](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | the attack suite is a golden set of attacks, with known right outcomes |
| 24 · Red teaming | [Evals 5 · Synthetic test data](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | generated variants of known attacks fill the suite's gaps |
| 24 · Red teaming | [Evals 6 · Regression evals in CI](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/05_run_reliably.ipynb) (Evals Lab 5) | the suite runs in CI and blocks a release when the attack success rate rises |
