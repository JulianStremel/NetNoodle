# Design: actors and orders (M6)

Status: implemented in v0.1.0 (design D-055; implementation and reviews D-057, D-058, D-059, D-062, D-063, D-072, D-073, D-074, D-075). Operator guide: [docs/guide/actions.md](../guide/actions.md).

## 1. Purpose

M5 records decisions. M6 executes them. An actor is a separate program that changes something in the network, for example it blocks a client in UniFi. Actors are the most dangerous part of netnoodle. Thus, each layer must refuse an order that it cannot verify.

## 2. Rules

1. The server never executes an action itself. Only actors execute actions.
2. Each order has an Ed25519 signature of the server. The actor verifies the signature, its own name, the expiry time, the nonce and its local allowlist before it executes the order.
3. An actor operates in **dry-run** mode by default. In dry-run mode it only writes what it would do. The operator must set `dry_run: false` in the configuration of the actor.
4. Only proposals in the state `approved` (approved by an operator) or `auto` (permitted by the rules and the guards) become orders.
5. The kill switch stops all new orders. Reverts continue.
6. An order with a TTL is reversed after the TTL. The server sends the revert order.
7. A revert changes only what its order changed. The actor keeps a journal per order; without a journal entry, a revert changes nothing (D-062, D-073).

## 3. Keys

- The server makes an Ed25519 key on the first start: `data/keys/order-ed25519.pem` (PKCS#8). The **Overview** page shows the public key.
- An actor gets the public key in the enrollment answer and stores it in its credentials file (pinned). `nn-actor enroll -order-key <base64>` makes enrollment fail if the server sends another key.
- Signature: the server signs the exact JSON bytes of the order. The envelope is `{"payload": "<base64 of the order JSON>", "sig": "<base64>"}`. The actor verifies the bytes first and parses them after that. No canonical JSON is needed.

## 4. Protocol (the actor connects to the server)

| Request | Purpose |
|---|---|
| `POST /v1/actor/hello` | The actor sends its version and capabilities (`proto.ActorHello`). |
| `GET /v1/orders?wait=25` | Long poll (default 25 s, at most 30 s; request deadline 60 s). The server answers with the envelopes for this actor (at most 64), or with an empty list. |
| `POST /v1/orders/result` | The actor sends `proto.OrderResult`. Late results are accepted for 24 h (idempotent). |

All requests use the bearer token of a peer with the role `actor`. Limits: 2 long polls per actor and 256 in total; hello and result at most 300 per 10 minutes (actor rate limiter). A disabled or provisional peer (onboarding not finished, `docs/design/onboarding.md`) gets no orders. An actor with a version that is too old gets no new orders, only reverts (D-070). For actors in a DMZ, the pull transport of `docs/design/pull-mode.md` can be used later in the other direction.

Each capability has an action, the identifier kinds that the actor can address (`target_id_kinds`), an optional target scope (`target_scope`, for example `proxmox.guest=<source>/*`; `/*` is a subtree, `proto.MatchesScope`), and for reversible actions the revert action.

## 5. Planner

For each proposal in state `approved` or `auto`:

1. When the proposal is approved (or becomes `auto`), the server stores a snapshot of the strong identifiers of the device. An order targets only identifiers that are in the snapshot and still on the device. If the identity changed (merge, new identifiers), the operator must approve again. Weak identifiers are never targets (D-058).
2. `auto` proposals run the guards and the kill switch again at plan time. No automatic action on a device that an agent took over in the last 30 days (D-074).
3. Find the actors with a capability for the action, that can address the device with a `target_id_kinds` entry, and whose target scope matches.
4. Rank: matching target scope, then a strong identifier, then the lowest peer ID. A revert always goes to the actor of the original order. The order uses ONE identifier kind (the first strong kind in the capability order), so an actor never gets, for example, an IP next to the MAC (D-057).
5. If no actor remains, the proposal gets the state `no-actor`. `approved` and `no-actor` proposals expire after 7 days.
6. MAC targets that only the device's own agent reported need an explicit override in the approval. The approval view shows the exact targets, ports and warnings (recent agent claim, agent-only MAC) (D-063).
7. `block-port` ports are filtered: invalid ports, duplicates, 22, 7443, 7444 and the server listen port are removed, at most 32 ports (D-063, D-072).
8. The server makes the order: `not_after` is now + 10 minutes, the nonce is random.

Order states: `queued` → `sent` → `done` | `failed` | `rejected` | `uncertain` | `expired`; `queued` orders can also become `cancelled` (kill switch). An expired `sent` order becomes `uncertain`. Terminal orders are deleted after 90 days, unless a revert still depends on them.

## 6. Actor checks

The actor (`internal/actor`, `nn-actor run`) checks each order in this order (D-057):

1. Signature with the pinned order key.
2. Actor name in the order is its own name.
3. Expiry: not after `not_after`, and `not_after` at most 1 h ahead.
4. Nonce: not seen before. The nonce is written to disk (fsync) before execution.
5. Allowlist (`allow`): deny by default; every target of the order must match. The allowlist must also allow the revert action of each allowed reversible action.
6. Backend checks (own protected lists, live state).
7. Rate limit `max_per_hour` (default 20). A revert is exempt only if the reverted order has an unreleased journal entry; rate-rejected reverts do not use revert attempts.

Results are kept in an outbox on disk until the server accepts them. A failure after a change reports `uncertain`, never `failed`. Results carry no raw upstream text.

## 7. Revert

- When an order with a TTL is `done` and the capability is reversible, the server schedules a revert order (`revert_action`, `revert_of`) at done + TTL. Orders without a TTL keep their journal entry.
- An `uncertain` result fails the proposal and queues a precautionary revert immediately.
- A fixed finding does NOT revert an executed order early: the server makes an event, and the operator can revert on the **Actions** page. The TTL revert stays.
- The operator can revert an order on the **Actions** page at any time.
- A revert is retried (at most 6 attempts). A revert that is blocked or fails makes an event with severity critical.

## 8. Actor programs

All backends are part of the Go program `nn-actor` (D-059: no separate Rust host actor).

| Backend | Action (revert) | Target | Notes |
|---|---|---|---|
| `log` | all (for tests) | all | writes only |
| `unifi` | `isolate` (`unisolate`) | `mac` | classic Network API `block-sta`/`unblock-sta`; needs a non-empty `never_block`; never blocks UniFi devices or the actor's own host MACs; an already blocked client stays blocked after the revert |
| `proxmox` | `isolate` (`unisolate`), `snapshot` | `proxmox.guest` within its source | `isolate` sets `link_down=1` on all NICs (no Proxmox firewall); refused with passthrough NICs or pending network changes; needs a non-empty `never_isolate`; at most `max_snapshots` (3) `nn-*` snapshots per guest |
| `host` | `block-port` (`unblock-port`), `stop-service` (`start-service`) | `agent=<agent of this host>` | own nftables table `inet netnoodle`, set elements with timeout min(TTL, `max_ttl`), so a block ends even without a revert; `ct state established,related accept`; prerouting drop only for `fib daddr type local`; `never_block_ports` default 22, 7443, 7444; the server also removes 22, 7443, 7444 and its own listen port; empty `never_block_ports` refused; blocks are reference-counted with the longest timeout; services only from `services` (root or polkit) |

Each actor has a local allowlist in its configuration: permitted actions and targets (for example `mac=bc:24:11:*`), and a limit of orders per hour. The allowlist is the last protection if the server is compromised. Example configurations: `deploy/nn-actor*.example.json`. Install with one command: `docs/design/onboarding.md` (kinds `actor-host`, `actor-unifi`, `actor-proxmox`; `dry_run: true` by default).

## 9. Risks

| Risk | Countermeasure |
|---|---|
| The server is compromised and sends harmful orders. | Local allowlist and rate limit on the actor; protected lists in the backends; dry-run by default; reversible actions only for `auto`. |
| An attacker replays an order. | Nonce store on disk on the actor, `not_after` limit (at most 1 h). |
| An attacker changes an order on the way. | Ed25519 signature over the exact bytes; TLS with the pinned server certificate. |
| An order isolates an important device. | Tag `protected` (mandatory guard), approval for `isolate` in the default rules, TTL and automatic revert, `never_block`/`never_isolate`/`never_block_ports`. |
| The identity of a device changes after the approval. | Target snapshot at approval; orders only for snapshot ∩ current strong identifiers. |
| An agent claims the MAC of another device. | Agent-only MAC targets need an override; no automatic action for 30 days after an agent takeover. |
| The revert fails, so the device stays blocked. | The revert is retried; a failed revert makes an event with severity critical; host blocks end by the nftables timeout. |
| A revert undoes a change that the actor did not make. | Journal per order; without a journal entry the revert changes nothing. |

## 10. Open points

From the reviews (D-072, D-073), not yet done:

- Pinning of actor capabilities (a compromised actor can announce new capabilities with its hello).
- Actor-side kill switch.
- Password step-up for approve and the kill switch.
- Approval bound to the displayed target snapshot (the operator approves exactly what the view showed).
- Actor onboarding on Windows (the one-liner supports only `agent` and `scan` there); pull transport for actors.
- Live test of the `unifi` backend without dry run (`block-sta` is not documented by Ubiquiti).
