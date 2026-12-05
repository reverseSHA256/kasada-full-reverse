package main

const liveOpcodeNotebookIntroduction = `# Opcode notebook

Updated 2026-10-23. User priority: read and map all opcodes before returning to other work. This file is explicitly requested by the user and supersedes the older rule against creating another Markdown file.

## What is mapped and what is proved

This notebook preserves every handler in each selected saved delivery: its pool slot, complete original source, SHA-256, source-bound Go operation sequence, primitive operand readers, and separate structural relationship to p.js. It also includes all 87 p.js handlers and the saved runtime dispatch transitions.

A source-bound execution plan, a structural p.js association, and an observed runtime opcode identity are different kinds of evidence. All three stay visible. A handler can have fully specified live semantics while having no p.js equivalent. A p.js association can remain ambiguous because normalization erased a field or reader distinction. That is not permission to pick a candidate. These distinctions prevent a coverage percentage from claiming more than the evidence establishes.

The originals in the code blocks are authoritative for evaluation order, literal property names, coercion points, and exception paths. The short operation names are an index, not a replacement for those bodies. No JavaScript is evaluated by the catalog generator or production header path. The generator parses sources and binds existing Go plans; original-engine comparisons remain research tools.

Each live JSON entry now has an explicit instruction record: semantic name, ordered operations, primitive reader kinds, complete string literals, original-source hash and canonical-source hash. The map reports semantic_instructions_mapped and semantic_instructions_unmapped independently of the older p.js structural categories. A literal property read and a string-concatenation prefix therefore retain their actual data in the mapping, including executable-looking strings that are never evaluated by those handlers.

### Verification added in this pass

The expanded primitive differential executes all 93 distinct primitive source bodies found across the saved pools against the Go handler Execute path. It passes **11,718 cases in Node and 11,718 in goja**, with identical original-engine observations. Cases cover value/register reader ordering, numeric/string/nullish and boundary values, conversion getters and hints, conversion mutations, stores, results, and exceptions injected at each observable prefix. Raw originals, both result sets and a manifest are in evidence/2026-10-22/opcode-catalog/primitive-originals/. The 52 original literal-property/record sources also pass 576 cases per engine against Go, retaining each original record layout and source identity.

That check first reproduced a real defect: the 904 four-operand (a >> b) ^ (c << d) source compiled and Evaluate worked, but Execute rejected it after the first two reads. Execute now performs the right shift before reading the second pair, performs their left shift, then XORs and stores. The before/after logs are retained. A direct production regression also exercises Execute rather than only Evaluate.

The original call/closure/try comparisons, nested-splice comparison, guarded and cached-scope comparisons, runtime identity tests, and current distinct-handler comparisons were rerun in this pass. They pass. The 110 raw-source pools have 20,017 original handler occurrences with source-bound plans; the historical original-522 pool adds 189 entries for 111 distinct live pools and 20,206 pool slots. Both p.js wrappers (87 and 86 slots) are included separately. The complete unfiltered race suite now passes with the current filesystem/network permissions; earlier socket-denied results were environmental, not a permanent exclusion. No new browser/CDP capture or live acceptance trial was performed.

### /tl response investigation: correction to earlier notes

The claim that the SDK has no /tl response handler was false. Retaining the actual XHR object shows a callable onreadystatechange at send and after timers. The research fixture had never delivered readyState 4 or a response, so its earlier traces could not establish post-response behavior. Opt-in offline replay now delivers the saved HTTP response, headers and body through the existing callback; it does not send a network request or invent a passing result.

For source SHA-256 550c27e0b71f25da82b27484cf511f48eea1ef6b53ae0eb5f615d29341003118, replaying the saved HTTP 200 / zero-byte response advances another 120,167 instructions. The ready-state guard is at PC 238086, status is read at PC 238114, state headers are consumed around PCs 110407-110584, and the program emits KPSDK:DONE. JSON reload is absent from the observed success continuation. The requested /fp URL advertises j-1.2.919; the decoder profile's j-1.2.917 label is a mechanism classification, not proof of the delivered application version. Use the source hash for identity.

The older source 24c29c31d8f2dff4d62252d0a8846be4693b59e2a1b3c8a04ef5c6dab2febf26 does contain a JSON reload method at entry PC 187435. An original-program branch test verifies that an empty argument exits before parsing; invalid JSON, an absent reload key and false take the no-reload continuation; true takes the reload continuation. This is a controlled method test, not proof that /tl invokes it. Keep it separate from the newer request's callback. See remaining.md section 11.65 and evidence/2026-10-22/tl-response-diagnosis/ for the wire evidence, real-response replay, synthetic status controls and exact limitations. Client bytecode does not establish why the server chose an empty response.

2026-10-23 reporting correction: the user prioritised response headers over the optional JSON body. A deeper check found that kasadaTLResponseMatchesReference still required reload:true despite the callback evidence above. That extra gate has been removed. Reports now expose tl_state_issued only after HTTP 200 and validation of nonempty ct plus finite numeric st; reference-shape matching additionally retains the measured no-re-interrogation-header condition. Reload is recorded only when actually present. Overall success still requires the separate post-TL session check. Re-auditing the saved SSO response gives state issued=true and reference shape=true, while the later /fp remains HTTP 429. The same native Chrome reference has a nonempty ct, numeric st and no r header. No live request was sent. See remaining.md section 11.66 and evidence/2026-10-23/tl-header-audit/.

## Identity and decoding rules

- A **p.js opcode** is an index into its own 87-handler table, bound to the saved j-1.2.522 input. Do not apply those numeric IDs to ips.js.
- A **live pool slot** indexes one decrypted delivery's handler pool. A different delivery can change the slot count, source text, register fields, tags, and assignments independently.
- A **runtime opcode** is the value encountered by dispatch. The program mutates the opcode-to-source relation. Resolve it through the full dispatched source hash and the observed transition sequence, never through the same-numbered pool slot.
- Decode with the source's own profile, capture clock, checksum, operand tags, string table, and delayed key. Reject an unsupported profile instead of silently borrowing another build's constants.
- Reader e(n) consumes a tagged value. The raw register reader comes from environment[5], with source-specific local names, and consumes the register operand using the original signed shift. Store a(n,value) consumes its destination after evaluating value. Scope v(n) must execute at the original position.
- Static counts of reader-call text are not full operand arities: counted loops repeat calls, branch paths differ, stores consume destinations, and helper calls have their own effects. The full original body and source-bound operation sequence carry that order.
- The final program word can be bootstrap trailer data. Linear decoding without the runtime dispatch permutation is not a valid disassembly of the executed stream.

## Frame, scope, and exception records

p.js frame registers are state.o: [0] PC, [1] scope, [2] call result, [3] arguments, [4...] positional arguments. Its scope stores h=this, a=callee, s=slots, o=caller registers, m=parent, i=catch, l=finally, T=parked return, P=jump target, e=jump count. Pending exception is state.n with value in Z. Registry and closure metadata have their own roles; identifiers that look alike are not interchangeable.

The canonical live records use state.R, scope.v slots, scope.O parent, scope.R caller, scope._ this, scope.T callee, scope.S catch, scope.y finally, scope.g parked return, scope.j jump target and scope.p jump count. State.U is a pending exception record whose value is $. State.s is the dispatch registry. Actual renamed deliveries require the helper-bound layout printed beside their tables. Lexical variables, quoted strings, public properties and code-source strings must retain their own identities.

The return helper parks a value and jumps to finally when required; otherwise it restores the caller frame and writes result register 2. Throw follows catch addresses through caller frames; a finally address alone does not intercept it. end_finally follows the observed pending-exception, jump, parked-return and saved-throw precedence. An undefined slot can still be present: scope lookup uses in rather than truthiness. Preserve all property/key conversions and effects already completed before a throw.
`

const liveOpcodeNotebookSemantics = `
## Reading the source-bound operation sequences

| Operation | Ordered meaning and important boundary |
| --- | --- |
| primitive:operator | Read the listed operand kinds in source order; apply JavaScript coercion at the original expression boundary; consume the destination when storing. Signed shifts, unsigned shifts, UTF-16 comparison, NaN and negative zero are significant. |
| primitive:add-minus | Compute (first + second) - third. Addition can concatenate strings; do not replace this with numeric reassociation. The source also places the third read after the first addition. |
| primitive:shr-xor-shl | Compute (first >> second) ^ (third << fourth), preserving the conversion and reader order between subexpressions. |
| primitive:or-plus-and / xor-plus-shifted-and | Preserve both subexpressions, their source order and coercions. These are compound operations, not aliases for one p.js opcode. |
| primitive:safeEval / process-probe / execSync / window.localState | Start from the literal text shown in the original source and concatenate the following values. The strings are data; these handlers do not evaluate or execute their text. |
| prop_get / prop_set | Read base and key (and value for set), then perform the property operation with the original receiver/key conversion and exception behavior. A getter or setter can run user code. |
| prop_get_literal | Read one base and use the exact literal property in the source. A detector phrase used as a key is not an instruction to modify the browser. |
| scope_chain_get / scope_chain_set | Read key (and write value), get the scope, follow parents testing key in slots, then get/store or write at the first match; exhausted lookup throws the literal ball. |
| scope_init / scope_decl | Read key and optional initial value before obtaining the current scope. Store the initial value or undefined in that scope. |
| capture_scope; cached_scope_init/decl | Obtain the scope ONCE before the subsequent operand reads, then reuse it for every initialization/declaration. Replacing these with repeated scope_init/scope_decl changes observable ordering and scope identity. |
| new_array | Resolve the mutable Array constructor at its source position, read length and construct, then store. |
| array_literal / object_literal | Create a literal object/array without consulting a mutable global constructor, then store. |
| move | Read a value and store it; the destination is consumed after the value read. |
| apply_vm_or_native | Read receiver, target and argument list. A matching VM closure switches frames with captured scope/registry metadata; otherwise call target.apply with the observed receiver and list. Prefix effects in fused handlers run first. |
| call:direct(N) | Read callee and N arguments, then invoke with the original direct-call receiver semantics. |
| call:construct-bound | Read constructor; copy the argument list through slice; unshift undefined; use Function.bind.apply and new in the original order. |
| call:construct-bound-reversed | Preserve the reversed Function.bind.apply argument order in this distinct original source. Do not equate it with ordinary construction. |
| call:program-splice | Capture the program array; look up splice/apply; increment the current PC where the source does; concatenate the supplied insertion words and call splice. This mutates the instruction array. |
| call:fetch-direct | Preserve the fetch('/favicon.ico') expression between the surrounding operand reads and pass its result as an argument; it is not an ordinary four-read call. |
| call:global / global-property | Load the global by the operand key; a fused property read follows in source order. |
| call:delete / instanceof / in-rr / in-vr / regexp | Preserve the exact reader kinds, mutable intrinsic lookups, proxy/property effects and thrown values shown in the original source. |
| load_realm[index] | Store that environment record itself, retaining identity. realm[0], realm[3], and realm[1][0 or 1] are distinct. |
| realm[3]_prop_set;load_realm[3] | Perform the property write on the realm record first, then store that same record. |
| set_finally_addr / set_catch_addr | Read an address and write the correct field on the current scope. Their normalized shapes are identical; the full original field and helper-bound layout distinguish them. |
| save_try_state_and_clear / restore_try_state | Save/restore the parked return, pending jump and jump count with the original record fields and clearing/precedence behavior. |
| scope_store_callee / scope_store_exception_and_clear | Read the destination slot, obtain the scope, save the callee or pending exception; clear only where the original does. |
| jump / jump_if_true / jump_if_false | Consume condition/target operands on the appropriate branch exactly as the source does. These handlers can read and discard a target on the branch not taken. |
| scope_chain_set;strict_ne(register,value);jump_if_false | Complete scope write first; compare separately read register/value operands and store that result; read a NEW branch condition and then its target. The condition is not implicitly the comparison result. |
| jump;activeModel_record / jump;module_record | Preserve the PC change followed by the source's additional record/property effect. The literal field and assigned value remain visible in the code block. |
| return_value / return_undefined / throw_value / end_finally | Use the frame/exception helpers and their original unwind behavior. return_value;throw_undefined is a distinct compound source. |
| create_closure_with_dispatch_registry | Read entry/name/length, capture the current scope, construct a callable that builds its frame at invocation, install descriptors in the original try/catch, and attach the dispatch-registry metadata. Prefix/suffix jumps retain their order. |
| for_in_string_keys_to_array | Enumerate string keys using JavaScript for-in, including inherited enumerable keys with shadowing/duplicate rules; push them in observed order and store the array. This is not Object.keys. |
| load_vm_state / load_this / load_exception_value / clear_exception / halt | Return the specified identity/value, clear the pending exception, or terminate as the original source specifies. |

### The 13 structurally unmatched slots in the 181-handler reference

These have source-bound live semantics, even though no complete p.js tiling is established:

| Slots | Reading |
| --- | --- |
| 1 | Capture one scope; initialize one slot; declare one slot. |
| 13 | Get the property whose literal key is Replace all instances of "window" with "document". The phrase is data. |
| 28, 140 | Load realm[3] and realm[0], respectively. |
| 49 | Read two values into locals; compare first < second; store. |
| 104, 134, 135, 152 | Capture one scope; declare 3, 5, 2, 4 slots, respectively. |
| 110 | Scope-chain write; strict_ne(register,value); independently read jump-if-false condition and target. |
| 158 | for-in string-key collection. |
| 166 | Capture one scope; initialize two slots; declare one slot. |
| 178 | Compound (first + second) - third with source-order coercion. |

### The seven ambiguous p.js associations in that reference

Slots 3, 12, 20, 121 and 125 have definite live operator/reader combinations: !=(register,register), -(value,register), *(value,register), ^(register,value), and |(register,value). The closest p.js candidates use different reader combinations. Keep the live readers and retain the candidates as structural associations, rather than selecting a numerically convenient p.js opcode.

Slots 85 and 94 write the finally and catch fields, respectively, in the full original canonical live sources. Independent property canonicalization makes both look like p.js 1 or 4. The source-bound control plans distinguish them. A renamed delivery must first bind its fields from the helpers; a per-handler normalized shape alone cannot establish that role.

### Structural matcher and differential evidence

The matcher retains exact, numeric, reader-variant, decomposed, decomposed-abrupt, unrolled, unrolled-guarded and derived-operation categories. It tiles complete source forms, retaining ambiguity and original text. Numeric canonicalization and collapsed local/field identities are weaker evidence than behavioral equivalence.

Saved controlled original-code comparisons include 840 guarded-splice cases, 504 cached-scope expansion cases, 3,696 cases per engine for eight call/closure/try mappings, and 168 cases per engine for the nested scope-write splice. The latter compares the original live body, original p.js sequence and analysis completion. Those are the saved pass counts, not new measurements made by this document generator. Original Node/goja sources and raw observations are in evidence/2026-10-22/opcode-map-validation/originals/ and opcode-map-nested/originals/.

The closure comparison retains a source-level qualification: when name-descriptor installation fails, inferred names p and t differ across original builds. Alpha-renaming is not equality of all observable strings. Source/name introspection, arbitrary proxy hosts, unsupported browser APIs and unseen deliveries remain outside a blanket equivalence claim. Executable plans and their controlled original fixtures are checked by the VM tests; the catalog's complete plan inventory alone is not a new original-engine execution test for every listed slot.
`

const liveOpcodeNotebookHint = `
## User-supplied Nike / Ticketmaster research hint

Added 2026-10-22 from the user's message. This is an external report supplied as a lead; no source files, capture samples or tests for that report were supplied here, so its empirical counts are not this project's measurements.

The report describes a Chrome decoder-end tap yielding 73,987 bytecode integers, a cipher parameter K=41, a disassembler and emulator. Its first cd recipe matched 0/9 captures, and approximately 44,800 recipe variants also failed. A crypto.subtle hook observed no calls because that build's hash was implemented in JavaScript. A concatenation hook reportedly revealed the actual hash input: a 16-character key from the first 16 characters of that session's ct. The apparent hardcoded key Zxty8hVSFU0CSpWT was reportedly a cookie name instead. The author reports BuildCD in production/kasada.go matching 23/23 captures and 8/8 fresh-session samples via TestCD_MatchesLiveVM. Ticketmaster reportedly has its own salt in tm-cd-params.json. Those paths are references from the report, not files confirmed in this workspace.

For browser-free ct minting, the report says jsdom failed because computed CSS was empty and its globals exposed implementation internals. It instead ran unmodified ips.js inside Node vm with controlled globals, captured the VM's encrypted TL XHR body and forwarded it through impit with a Chrome transport fingerprint. It reports TL acceptance in 3/3 attempts on Sep 1–2; no year was supplied. It emphasizes supplying properties Chrome actually has and keeping iframe built-ins in an independent realm. It later used coherent device profiles covering UA, display, GPU, timezone, canvas and audio.

### How the hint changes this project's research notes

1. Follow the ACTUAL operands and intermediate concatenations feeding the bundled hash. Do not infer a key or salt merely because a string looks cryptographic. Label cookie names, keys, salts and tenant constants only after tracing their consumers.
2. Record session linkage without putting session tokens in this public-facing notebook. The prefix-of-ct recipe, K=41 and 73,987-word count belong to the reported delivery; they must not be copied into a different build's decoder or PoW path without an original-code match.
3. The saved j-1.2.522 work implementation already records exact hash inputs through WorkResult.HashInputs. Its observed seed is exn + ", " + difference + ", " + full id, optionally followed by the established ykj and zsr terms; score is 2^52/(first-13-hex-digits+1). This report does not override that evidence.
4. Trace concatenation through the Go operand/coercion observations and saved original-code fixtures. A crypto.subtle-only hook cannot observe a pure-JavaScript hash. Do not resume CDP: the user's 2026-10-22 ban remains in force.
5. Clean iframe realm identities and coherent measured properties are useful leads. Do not fabricate a blanket non-undefined default: some APIs are genuinely absent or deliberately throw. Preserve absence, descriptors, prototypes and intrinsic identities from evidence.
6. The report's Node vm/impit pipeline is a research comparison, not a production implementation to copy. This project's header-emission path remains pure Go, with its existing tls-client transport and one instructed UA.
7. Acceptance counts in that report do not establish acceptance here. Keep exact source/build/session provenance, original-code differential results, the server verdict, and protected-operation outcome separate.

## Reproduce and maintain

Run the catalog from the project root with the saved catalog-input.json and -mode live-opcode-catalog; its -out path is opcodes.md. The generator refreshes JSON maps and checks every source-plan hash before replacing the notebook. It fails on unsupported handlers rather than publishing a silently incomplete inventory. Preserve original inputs under source/. New mappings require reading the original body, observing its effects in a controlled original-engine fixture, then checking the Go behavior. Keep p.js associations separate from native live operations and runtime dispatch observations.

~~~sh
go run ./cmd/kasada -mode live-opcode-catalog -input evidence/2026-10-22/opcode-catalog/catalog-input.json -out opcodes.md
go test ./cmd/kasada -run 'TestLiveOpcode|TestLiveCurrentDistinct' -count=1
~~~
`
