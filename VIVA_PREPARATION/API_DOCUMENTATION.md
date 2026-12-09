# API and WebSocket reference

The local backend uses http://127.0.0.1:8000. FastAPI publishes HTTP contracts at /docs and /openapi.json. Below are the registered application routes and handler signatures. Request and WebSocket arguments are framework-injected. Body models are expanded below. File uploads use multipart form data. Path parameters appear in braces. See the handler for conditional responses.

## Access and examples

The HTTP guard protects /api/ and /honeypot/ except /api/portal/. Operator login accepts a JSON key and issues the HttpOnly SameSite=Strict qfids_operator cookie. The guard checks request origin and session. Portal routes implement separate customer checks. Invalid login gives 401; cross-site requests can give 403; an unknown incident ID gives 404.

POST /api/datasets/evaluate without a file evaluates the bundled CSV and returns split sizes, hash, confusion counts and metrics. POST /api/quantum/experiment takes seed, pulses, noise and interception and returns counts, settings and QBER. POST /api/incidents/{incident_id}/action accepts investigate, terminate, divert, block or alert and returns the updated incident. See [working PowerShell requests](DEMONSTRATION_SCRIPT.md).

The /ws handler checks origin and session and sends init with incidents, blocklist and log. A tick carries ts, channels and global. A log carries an entry; incident_step carries an incident. The server checks the session again before forwarding queued updates and unsubscribes on disconnect. The client schedules reconnection after 1.5 seconds.

## Registered handlers

| Method and path | Handler and parameters | Returned fields or response expression (representative branch) |
|---|---|---|
| POST /api/operator/login | operator_login(body: OperatorLogin) | reply |
| GET /api/operator/session | operator_session() | role |
| POST /api/operator/logout | operator_logout(request: Request) | reply |
| GET /api/operator/audit | operator_audit() | storage.history(...) |
| POST /api/incidents/{incident_id}/action | incident_action(incident_id: str, body: IncidentAction) | inc.to_dict(...) |
| GET / | root() | service, short, version, tagline, channels, customer_portal |
| GET /portal | customer_portal() | HTMLResponse(...) |
| GET /api/channels | list_channels() | channels |
| GET /api/incidents | list_incidents() | incidents |
| GET /api/blocklist | list_blocklist() | entries |
| POST /api/blocklist/remove | remove_block(body: UnblockBody) | ok, ip |
| POST /api/attack | trigger_attack(body: AttackBody, request: Request) | ok, diverted, channel_id, attack_type, attacker_ip, attacker_port, mitre, wire, message |
| GET /api/log/download | download_activity_log(since: Optional[float]=None) | StreamingResponse(...) |
| POST /api/reset/{channel_id} | reset_channel(channel_id: str) | ok |
| POST /api/reset | reset_all() | ok |
| POST /api/mode/{channel_id} | set_channel_mode(channel_id: str, body: ModeBody) | ok, mode, message |
| POST /api/mode | set_all_modes(body: ModeBody) | ok, mode, results |
| GET /api/capture | capture_status() | sessions |
| POST /api/capture/{channel_id} | start_capture(channel_id: str, body: CaptureRequest, request: Request) | ch.pcap_source.health(...) |
| GET /api/sources/health | sources_health() | channels, scapy_installed |
| POST /api/bb84/eve/{channel_id} | bb84_set_eve(channel_id: str, body: BB84EveBody) | ok, eve_fraction |
| POST /api/pcap/upload/{channel_id} | pcap_upload(channel_id: str, file: UploadFile=File(...)) | ok, channel_id, filename, total_packets, size_bytes |
| POST /api/hqnn/encrypt | hqnn_encrypt(req: HQNNEncryptRequest, request: Request) | ok, ciphertext_packet, plaintext_length, channel_used, key_bits_used |
| POST /api/hqnn/decrypt | hqnn_decrypt(req: HQNNDecryptRequest, request: Request) | ok, plaintext, verified |
| GET /api/hqnn/stats | hqnn_stats() | _hqnn.get_stats(...) |
| GET /api/hqnn/self-test | hqnn_self_test() | _hqnn.self_test(...) |
| POST /api/hqnn/deep-encrypt | hqnn_deep_encrypt(req: DeepEncryptRequest, request: Request) | ok, ciphertext |
| POST /api/hqnn/deep-decrypt | hqnn_deep_decrypt(req: DeepDecryptRequest, request: Request) | ok, plaintext, verified |
| GET /api/hqnn/depth-report | hqnn_depth_report() | _hqnn.encryption_depth_report(...) |
| GET /api/hqnn/avalanche | hqnn_avalanche(channel_id: str='ch-a') | _hqnn.avalanche_test(...) |
| GET /api/hqnn/deep-self-test | hqnn_deep_self_test() | _hqnn.deep_self_test(...) |
| GET /honeypot/serve | honeypot_serve(request: Request) | ok, ts, your_ip, rows, quantum_meta, warning_for_operators |
| GET /api/honeypot/quantum-decoy | quantum_decoy_view() | _qhp.generate_quantum_decoy(...) |
| GET /api/honeypot/entropy-stats | quantum_entropy_stats() | _qhp.get_entropy_stats(...) |
| POST /api/honeypot/deception/serve | honeypot_deception_serve(req: DeceptionTierRequest) | _qhp.get_deception_engine().serve_tier(...) |
| GET /api/honeypot/deception/intel/{attacker_ip} | honeypot_deception_intel(attacker_ip: str) | _qhp.get_deception_engine().intel_report(...) |
| GET /api/honeypot/deception/overview | honeypot_deception_overview() | _qhp.get_deception_engine().overview(...) |
| GET /api/honeypot/environment | honeypot_environment(attacker_ip: Optional[str]=None) | _qhp.get_deception_engine().environment_profile(...) |
| GET /api/honeypot/deception/walkthrough | honeypot_deception_walkthrough(attacker_ip: str='203.0.113.88') | walkthrough, intel |
| GET /api/hqnn/rotation-stats | hqnn_rotation_stats() | total_rotations, rotate_every |
| POST /api/hqnn/rotate-key | hqnn_rotate_key(request: Request) | ok, stats |
| POST /api/hqnn/encrypt-rotating | hqnn_encrypt_rotating(req: HQNNEncryptRequest, request: Request) | ok, ciphertext_packet, key_generation, rotation_stats |
| POST /api/hqnn/decrypt-rotating | hqnn_decrypt_rotating(req: HQNNDecryptRequest, request: Request) | ok, plaintext, verified |
| GET /api/intelligence/correlation | intel_correlation() | _intel.get_correlation_snapshot(...) |
| GET /api/intelligence/hardening | intel_hardening() | _intel.get_hardening_snapshot(...) |
| POST /api/intelligence/run-hardening | intel_run_hardening() | _intel.run_hardening_cycle(...) |
| GET /api/intelligence/mitre | intel_mitre() | _intel.MITRE_MAP |
| GET /api/intelligence/posture/{channel_id} | intel_posture(channel_id: str) | _intel.compute_posture(...) |
| GET /api/intelligence/explain/{channel_id} | intel_explain(channel_id: str) | _intel.explain_anomaly(...) |
| GET /api/intelligence/snapshot | intel_snapshot() | _intel.get_intelligence_snapshot(...) |
| GET /api/defenses/overview | defenses_overview() | overview |
| GET /api/defenses/self-test | defenses_self_test() | _defenses.self_test(...) |
| POST /api/defenses/decoy-state | defenses_decoy_state(eve_pns: bool=False) | result.to_dict(...) |
| POST /api/defenses/authenticate | defenses_authenticate(inject_mitm: bool=False) | _defenses.get_authenticator().demo_roundtrip(...) |
| GET /api/channels/{channel_id} | channel_detail(channel_id: str) | channel, incidents, incident_count, active_incident_count |
| GET /api/portal/config | portal_config() | provider, firebase |
| GET /api/portal/plans | portal_plans() | _customers.list_plans(...) |
| POST /api/portal/login | portal_login(req: CustomerLoginRequest) | ok, token, customer |
| POST /api/portal/logout | portal_logout(authorization: Optional[str]=Header(None)) | ok |
| GET /api/portal/available-channels | portal_available_channels() | channels |
| POST /api/portal/register | portal_register(req: CustomerRegisterRequest) | ok, token, customer |
| GET /api/operator/history/{kind} | saved_history(kind: Literal['experiment', 'monitor', 'event']) | storage.history(...) |
| GET /api/portal/me | portal_me(authorization: Optional[str]=Header(None)) | cust.public_dict(...) |
| GET /api/portal/channels | portal_channels(authorization: Optional[str]=Header(None)) | channels, owned_channel_ids |
| GET /api/portal/channels/{channel_id} | portal_channel_detail(channel_id: str, authorization: Optional[str]=Header(None)) | channel, incidents, incident_count |
| GET /api/portal/summary | portal_summary(authorization: Optional[str]=Header(None)) | customer, security_summary |
| GET /api/attacker/whoami | attacker_whoami(request: Request) | ip, port, user_agent, fingerprint, first_seen_iso, blocked, total_attempts, successful, blocked_count |
| GET /api/attacker/status | attacker_status(request: Request, source_ip: Optional[str]=None) | ip, status, blocked, in_honeypot, attempts, successful, diverted_count, blocked_count, honeypot_session |
| POST /api/attacker/honeypot-explore | attacker_honeypot_explore(req: HoneypotExploreRequest) | ok, command, tier, payload, session, blocked_now, intel, note |
| GET /api/attackers | list_attackers() | attackers |
| GET /attacker | attacker_console() | HTMLResponse(...) |
| WEBSOCKET /ws | ws_stream(ws: WebSocket) | message stream |
| POST /api/datasets/evaluate | evaluate_dataset(seed: int=Query(42, ge=0, le=4294967295), file: Optional[UploadFile]=File(None)) | report |
| POST /api/quantum/experiment | quantum_experiment(body: QuantumExperiment) | report |

## Request body models

Default values and validation constraints below come directly from the Pydantic declarations.

**OperatorLogin**

~~~python
key: str = Field(min_length=1, max_length=512)
~~~

**IncidentAction**

~~~python
action: Literal['investigate', 'terminate', 'divert', 'block', 'alert']
~~~

**UnblockBody**

~~~python
ip: str
~~~

**AttackBody**

~~~python
channel_id: str
attack_type: str = Field(..., pattern='^(mitm|replace|relay|inject)$')
attacker_ip: Optional[str] = None
attacker_port: Optional[int] = Field(None, ge=0, le=65535)
platform: Optional[str] = None
hostname: Optional[str] = None
technique: Optional[str] = None
payload_b64: Optional[str] = None
spoof_mac: Optional[str] = None
target_port: Optional[int] = None
packet_count: Optional[int] = None
~~~

**ModeBody**

~~~python
mode: str = Field(..., pattern='^(simulated|pcap|dataset|cicids|pcap_file|anu_qrng|bb84)$')
~~~

**CaptureRequest**

~~~python
interface_id: str
authorized: bool
~~~

**BB84EveBody**

~~~python
eve_fraction: float = Field(..., ge=0.0, le=1.0)
~~~

**HQNNEncryptRequest**

~~~python
plaintext: str
channel_id: Optional[str] = 'ch-a'
sample_key_bits: int = Field(256, ge=128, le=512)
~~~

**HQNNDecryptRequest**

~~~python
nonce: str
ciphertext: str
mac: str
n_chunks: int
timestamp: float
key_id: str
channel_id: Optional[str] = 'ch-a'
~~~

**DeepEncryptRequest**

~~~python
plaintext: str
channel_id: Optional[str] = 'ch-a'
sample_key_bits: int = Field(256, ge=128, le=512)
~~~

**DeepDecryptRequest**

~~~python
token: str
~~~

**DeceptionTierRequest**

~~~python
attacker_ip: str = '203.0.113.50'
tier: str = Field('banner', pattern='^(banner|services|filesystem|database|credentials)$')
~~~

**CustomerLoginRequest**

~~~python
password: Optional[str] = Field(None, max_length=512)
email: Optional[str] = None
token: Optional[str] = None
id_token: Optional[str] = None
~~~

**CustomerRegisterRequest**

~~~python
password: Optional[str] = Field(None, max_length=512)
name: str
company: str
email: str
plan: str = 'starter'
channels: list[str] = Field(default_factory=list)
id_token: Optional[str] = None
~~~

**HoneypotExploreRequest**

~~~python
source_ip: str
command: str = Field(..., pattern='^(whoami|services|ls|files|db|database|creds|credentials|exfil)$')
~~~

**QuantumExperiment**

~~~python
seed: int = Field(42, ge=0, le=4294967295)
pulses: int = Field(1000, ge=1, le=10000)
noise: float = Field(0.015, ge=0, le=0.5)
interception: float = Field(1.0, ge=0, le=1)
~~~

### HQNN exchanges

The three encryption routes require an active BB84 source. HTTP 409 explains source, sifting, QBER or capacity failures. The injected request identifies the operator session. Return the original packet for basic/rotating decryption or the token for deep decryption. HTTP 404 means the session cannot access that exchange or the key expired. The rotate-key action retires this session's rotating packets.
