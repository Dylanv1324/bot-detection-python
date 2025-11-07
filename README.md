# Bot Detection Protocol

An extensible, multi-layer protocol for detecting automated traffic. It models behavioral velocity, fingerprint integrity, automation surfaces, and resource pressure to deliver an actionable risk decision per request.

## Key capabilities

- **Layered scoring**: Combines six complementary rule families with adaptive weighting instead of relying on a single heuristic.
- **Signal normalization**: Extracts normalized velocity, entropy, navigation, and resource pressure signals from raw HTTP telemetry.
- **Risk orchestration**: Converts scores into the stages `normal → elevated → high → critical` with matching enforcement actions.
- **Pluggable context**: Accepts custom IP reputation lookups or additional signals without modifying the core evaluator.
- **Reference simulation**: Includes a repeatable event simulator (`examples/simulate_events.py`) to visualize the score outputs.

## Protocol architecture

1. **Ingest** `RequestEvent` objects that describe HTTP activity (actor identifiers, headers, device hints, payload size, optional geo coordinates).
2. **Historical context** is maintained in a sliding `EventHistory` (default 30‑minute horizon). It supports velocity, switch-rate, and novelty queries.
3. **Signal extraction** converts raw telemetry into numeric signals such as `velocity_pressure`, `fingerprint_entropy`, `session_gap_seconds`, and `payload_pressure`.
4. **Rule evaluation** layers six weighted rule families:
   - `velocity-pressure`
   - `fingerprint-integrity`
   - `automation-surface`
   - `geo-consistency`
   - `session-drift`
   - `resource-pressure`
5. **Decisioning** aggregates rule outputs, applies adaptive thresholds, and emits a `DetectionResult` with severity, recommended action, signals, and explanations.

### Signals at a glance

| Signal | Description |
| --- | --- |
| `velocity_pressure` | User/IP activity vs. rolling global baseline |
| `session_ip_switch_rate` | Frequency of IP changes within a session |
| `fingerprint_entropy` | Shannon entropy over UA + client hints |
| `automation_surface` | UA/header automation keywords, headless hints |
| `header_anomaly` | Structural inconsistencies vs. real browsers |
| `geo_velocity_kmh` | Travel speed derived from geo coordinates |
| `endpoint_novelty` | Rarity of the endpoint within recent user history |
| `payload_pressure` | Combined payload size and latency pressure |
| `signal_confidence` | Coverage ratio of populated telemetry fields |

## Repository layout

- `bot_detection/models.py` – shared dataclasses (`RequestEvent`, `DetectionResult`, `RuleEvaluation`).
- `bot_detection/signals.py` – feature extraction helpers and heuristics.
- `bot_detection/protocol.py` – `BotDetectionProtocol`, rule logic, and `EventHistory`.
- `examples/simulate_events.py` – CLI demo that streams mixed human/bot traffic through the protocol.

## Running the demo

```bash
python -m examples.simulate_events
```

The script prints each synthesized event along with the computed risk, risk level, recommended action, and the dominant rule contribution. Adjust actors or add new behaviors in `examples/simulate_events.py` to explore how the model reacts.

## Integrating with real telemetry

1. **Map request data** into `RequestEvent`. Supply as many optional fields as possible (geo coordinates, TLS fingerprints, device IDs) to boost `signal_confidence`.
2. **Warm up history** by feeding normal traffic for a few minutes before enforcing. This stabilizes adaptive velocity baselines.
3. **Plug in reputation** by passing a callable to `BotDetectionProtocol(reputation_lookup=...)` that returns a `0‑1` risk score for an IP (e.g., from abuse feeds).
4. **Act on `DetectionResult`**:
   - `normal` → allow but log aggregated signals.
   - `elevated` → require step-up authentication.
   - `high` → challenge via CAPTCHA/WebAuthn.
   - `critical` → block and alert SOC.
5. **Extend rules** by appending new `Rule` instances to `protocol.rules`. Rules receive the latest `signals` dict and can inject bespoke reasoning.

## Testing ideas

- Feed historical logs through the protocol offline to build score distributions for legitimate vs. automated sessions.
- Create targeted unit tests per rule (e.g., ensure low entropy fingerprints exceed a minimum score).
- Stress-test performance by replaying high-volume traffic and tuning `history_horizon` plus thresholds to match SLOs.

This repository ships without third-party dependencies so it can be embedded inside existing services or scheduled analytics jobs without additional packaging steps.
