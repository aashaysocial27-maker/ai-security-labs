# The 24 AI Security concepts and the earlier concepts they build on

Generated from `seclab/concepts.py`.

## By step

| # | Concept | Lab | Chain | In one line |
|---|---|---|---|---|
| 1 | OWASP Top 10 for LLMs | 1 · Threats | Attack | A ranked list of the ten biggest security risks for applications built on LLMs |
| 2 | Prompt injection | 1 · Threats | Attack | A user types instructions that try to override the assistant's own rules |
| 3 | Indirect prompt injection | 1 · Threats | Attack | Hidden instructions arrive inside content the assistant reads: a document, web page, email or tool result |
| 4 | Jailbreaks | 1 · Threats | Attack | Tricks that talk a model out of its safety rules: role-play, hypotheticals, encodings, many small steps |
| 5 | Never trust client-sent history | 2 · Input | Boundary | Rebuild the conversation from the server's own records; never accept history from the app |
| 6 | Input guardrails | 2 · Input | Boundary | Checks on every incoming message before the model sees it |
| 7 | PII redaction | 2 · Input | Privacy | Find personal data such as card and phone numbers, and mask it before it travels or is stored |
| 8 | Content moderation | 3 · Output | Boundary | Detect harmful content such as abuse, threats, self-harm or illegal requests, in messages and replies |
| 9 | Output validation | 3 · Output | Boundary | Check the model's output before anything uses it: links, formats, tool arguments, amounts |
| 10 | Data leakage | 3 · Output | Privacy | Stop the assistant revealing what it shouldn't: other customers' data, internal documents, its own prompt |
| 11 | Data privacy | 4 · Data | Privacy | Handle personal data lawfully: a clear purpose, the minimum needed, limited retention, the user's rights |
| 12 | Access control in RAG | 4 · Data | Knowledge | The search behind the assistant returns only documents the current user may see |
| 13 | Data poisoning | 4 · Data | Knowledge | Attackers plant false or malicious content in the data a model learns from or searches |
| 14 | Memory poisoning | 4 · Data | Knowledge | Attackers try to plant false facts or instructions in the assistant's long-term memory |
| 15 | Least-privilege tools | 5 · Actions | Agency | Give the assistant only the tools and permissions its job needs, and nothing more |
| 16 | Authorization for agents | 5 · Actions | Agency | Check every tool call against the real user's permissions, outside the model |
| 17 | Human approval for actions | 5 · Actions | Agency | A person confirms high-risk actions before they happen |
| 18 | Tool sandboxing | 5 · Actions | Agency | Run tools and file processing in an isolated environment with no access to anything else |
| 19 | Secrets management | 6 · Secrets & trust | Secrets | Keep keys and passwords in a vault, give them only to the code that needs them, never to the model |
| 20 | API key rotation | 6 · Secrets & trust | Secrets | Replace keys regularly and immediately after a suspected leak, without downtime |
| 21 | MCP server trust | 6 · Secrets & trust | Secrets | Only connect MCP servers you trust, review their tools, pin versions and watch for changes |
| 22 | Audit logging | 7 · Operate | Assurance | Record who did what, when, through which tool and with whose approval, in logs that can't be altered |
| 23 | Fail-open vs fail-closed | 7 · Operate | Assurance | Decide in advance what happens when a security check itself fails or is unavailable |
| 24 | Red teaming | 7 · Operate | Assurance | Attack your own assistant, systematically, before real attackers do |

## Chains

- **Attack** (1 → 2 → 3 → 4): Know the enemy: how attackers turn words into weapons against an LLM
- **Boundary** (5 → 6 → 8 → 9): Check everything that crosses a boundary, in and out
- **Privacy** (7 → 10 → 11): Personal data: hide it, don't leak it, and handle it lawfully
- **Knowledge** (12 → 13 → 14): What the assistant reads and remembers must be allowed and clean
- **Agency** (15 → 16 → 17 → 18): An assistant that acts must have limited powers, checked permissions and a human for big decisions
- **Secrets** (19 → 20 → 21): Keys, tokens and third-party servers: the plumbing attackers love
- **Assurance** (22 → 23 → 24): Prove what happened, decide how to fail, and attack yourself first

## Bridge from the LLM, RAG, System Design, AI Agents and Evals tracks

| Security concept | Builds on | How |
|---|---|---|
| 1 · OWASP Top 10 for LLMs | [Evals 1 · Error analysis](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | a risk register is error analysis for attacks: name each risk, score it, fix the worst first |
| 2 · Prompt injection | [LLM 6 · System prompts](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/02_build_the_prompt.ipynb) (LLM Lab 2) | the system prompt is text like any other: roles are hints, not a security boundary |
| 2 · Prompt injection | [Agents 3 · Tool calling](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | a hijacked model can only ask for tool calls; what the tools allow decides the damage |
| 3 · Indirect prompt injection | [RAG 2 · Document parsing](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/01_collect_and_parse.ipynb) (RAG Lab 1) | hidden text survives document parsing unless the parser drops it on purpose |
| 3 · Indirect prompt injection | [Agents 8 · Web search tool](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | web pages and tool results are text from outside, read straight into the context |
| 4 · Jailbreaks | [LLM 10 · Tokenization](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/03_count_and_price.ipynb) (LLM Lab 3) | base64 and other encodings change the tokens a classifier sees, so decode before scoring |
| 4 · Jailbreaks | [LLM 12 · Context window](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/03_count_and_price.ipynb) (LLM Lab 3) | many-shot jailbreaks fill the context window with fake examples |
| 5 · Never trust client-sent history | [Agents 21 · Short-term memory](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/05_context.ipynb) (Agents Lab 5) | short-term memory is the history re-sent every turn; here the server owns it, never the app |
| 6 · Input guardrails | [Evals 2 · Human labeling](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | the guard's threshold is chosen on people's labels, like any classifier |
| 6 · Input guardrails | [SD 20 · Timeouts](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the guard has a latency budget and a timeout, like every call on the request path |
| 7 · PII redaction | [Agents 30 · Validate memory before saving](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | the Luhn check that kept a card number out of memory now runs before anything is logged |
| 8 · Content moderation | new in this track | |
| 9 · Output validation | [LLM 20 · Structured outputs](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/05_model_writes.ipynb) (LLM Lab 5) | structured outputs give the validator a schema to check |
| 9 · Output validation | [Agents 5 · Tool call validation](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | tool calls were validated before running; replies and links get the same treatment |
| 9 · Output validation | [Agents 6 · Fallback for bad model output](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | retry once, then fall back to a safe message |
| 10 · Data leakage | [LLM 6 · System prompts](https://colab.research.google.com/github/aashaysocial27-maker/llm-concepts-labs/blob/main/notebooks/02_build_the_prompt.ipynb) (LLM Lab 2) | an extraction attack tries to make the model repeat its system prompt |
| 10 · Data leakage | [SD 10 · Semantic caching](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/03_budget_and_cache.ipynb) (SD Lab 3) | a shared semantic cache can answer one customer with another's personal reply |
| 11 · Data privacy | [Agents 23 · Long-term memory](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/06_recall.ipynb) (Agents Lab 6) | long-term memory is one of the stores a deletion request must reach |
| 11 · Data privacy | [Evals 21 · Tracing](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | traces hold the conversation too, so they need retention and deletion |
| 12 · Access control in RAG | [RAG 15 · Metadata filtering](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/05_retrieve_and_rank.ipynb) (RAG Lab 5) | metadata filtering is how the search keeps to the chunks this user may read |
| 12 · Access control in RAG | [SD 3 · Multi-tenant design](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/01_arrive.ipynb) (SD Lab 1) | each customer is a tenant: one customer's statements never reach another's search |
| 13 · Data poisoning | [RAG 1 · Data collection & ingestion](https://colab.research.google.com/github/aashaysocial27-maker/rag-concepts-labs/blob/main/notebooks/01_collect_and_parse.ipynb) (RAG Lab 1) | the ingestion pipeline is where a poisoned document gets in, or gets stopped |
| 13 · Data poisoning | [Evals 19 · Regression evals in CI](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/05_run_reliably.ipynb) (Evals Lab 5) | removing a bad source re-runs the regression evals, like any change |
| 14 · Memory poisoning | [Agents 29 · Memory extraction](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | memory extraction decides what gets saved; here only from what the user confirmed |
| 14 · Memory poisoning | [Agents 30 · Validate memory before saving](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/07_remember.ipynb) (Agents Lab 7) | validate before saving: a fact from a document or tool result is not the user's |
| 15 · Least-privilege tools | [Agents 4 · Tool design](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | tool design for tasks, not systems: create_dispute, not call_api |
| 16 · Authorization for agents | [Agents 9 · External API integration](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | an external API call carries a token; here it is the user's delegated one, never a super-key |
| 17 · Human approval for actions | [Agents 42 · Human in the loop](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/09_production.ipynb) (Agents Lab 9) | human in the loop: the agent pauses until a person approves |
| 17 · Human approval for actions | [Agents 41 · State and checkpoints](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/09_production.ipynb) (Agents Lab 9) | the paused run is a checkpoint that resumes with exactly the approved arguments |
| 18 · Tool sandboxing | [Agents 7 · Tool execution workflows](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/02_use_tools.ipynb) (Agents Lab 2) | a tool execution workflow, now run in a disposable machine with no network |
| 18 · Tool sandboxing | [SD 24 · Async job pipelines](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/07_scale_and_spend.ipynb) (SD Lab 7) | parsing uploads is an async job pipeline, sized with Little's law |
| 19 · Secrets management | [Agents 9 · External API integration](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | partner APIs need keys; the tool server holds them, the model never sees them |
| 20 · API key rotation | new in this track | |
| 21 · MCP server trust | [Agents 11 · MCP servers](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | an MCP server supplies tools and their descriptions to the agent |
| 21 · MCP server trust | [Agents 12 · MCP clients](https://colab.research.google.com/github/aashaysocial27-maker/ai-agents-labs/blob/main/notebooks/03_connect.ipynb) (Agents Lab 3) | the MCP client is where the allow-list and the description hashes are checked |
| 22 · Audit logging | [Evals 21 · Tracing](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | every audit event carries the trace ID, so an investigation can open the full trace |
| 22 · Audit logging | [Evals 22 · OpenTelemetry for LLMs](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/06_trace.ipynb) (Evals Lab 6) | OpenTelemetry spans, with secrets dropped, feed the audit trail |
| 23 · Fail-open vs fail-closed | [SD 21 · Circuit breakers](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the circuit breaker decides when to stop calling a failing guard |
| 23 · Fail-open vs fail-closed | [SD 22 · Model fallbacks](https://colab.research.google.com/github/aashaysocial27-maker/ai-system-design-labs/blob/main/notebooks/06_survive_failure.ipynb) (SD Lab 6) | the fallback for a failed guard is decided in advance, like a model fallback |
| 24 · Red teaming | [Evals 3 · Golden datasets](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | the attack suite is a golden set of attacks, with known right outcomes |
| 24 · Red teaming | [Evals 4 · Synthetic test data](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/01_test_set.ipynb) (Evals Lab 1) | generated variants of known attacks fill the suite's gaps |
| 24 · Red teaming | [Evals 19 · Regression evals in CI](https://colab.research.google.com/github/aashaysocial27-maker/Evals-labs/blob/main/notebooks/05_run_reliably.ipynb) (Evals Lab 5) | the suite runs in CI and blocks a release when the attack success rate rises |
