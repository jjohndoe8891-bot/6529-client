# Wave delivery and recovery

A Wave is a conversation and a drop is a post in it. The 6529 API returns the current revision of a drop. Given the signed events behind that revision and the grants to verify them, Client can work out which edit to show and which reactions still count.

The distinction matters when a device changes relays. It can use an event ID to recognize an edit it has already seen, but it cannot ask the new relay to resume at the old relay’s cursor.

## One post, two ways to confirm it

The [service outbox](../crates/core/src/outbox.rs) persists a serialized request and `client_drop_id` before submission. A connection loss between server acceptance and receipt of the HTTP response leaves the local operation pending. The live creation frame can settle the operation independently if it carries the same identifier.

```mermaid
sequenceDiagram
    participant A as Client
    participant O as Local outbox
    participant W as Wave service
    A->>O: Save body and client_drop_id
    A->>W: Create drop with that identifier
    W-->>A: Live creation frame with the same identifier
    A->>O: Settle the pending post
    W-->>A: Delayed create response for the same drop
    A->>A: Keep one server copy
```

The create response can also arrive first. Sometimes the connection fails before either confirmation arrives. For a retry, preserve the exact body and identifier. Generating a fresh identifier makes the second request look like a new action.

An expired sign-in (`401`) keeps the post for a later retry. A success response that cannot be read does the same while the request carries its identifier.

Use [`enqueue_for`](../crates/core/src/outbox.rs) with the active API when queuing an HTTP post. The store saves an account identifier alongside the pending request in the same transaction. The HTTP adapter checks the deployment, wallet and role before each write. A renewed sign-in for the same account can resume the post. After an account switch, return to the original account to retry. An older row without an account binding stays local. Check whether the service accepted it before resubmitting.

The signed event queue also records the account at submission. Waiting for the original account consumes no retry attempts. The existing age limit for signing still applies. Sources that use different posting accounts cannot share a submission. The adapter checks the account against the same sign-in it uses to send. A source that relies only on the event signature can still deliver it. A custom adapter with changeable credentials must check the queued account when it selects credentials for the write.

The server has a role in this guarantee. The client supports older services that reject the identifier and can fall back to requests that omit it. On that path, the service cannot use `client_drop_id` to recognize a retry. A timeout leaves the outcome uncertain.

The [action state machine](../crates/core/src/lifecycle/mod.rs) calls server acceptance `submitted` and displays it as **Posted**. This describes the service's response. It says nothing about which readers have received the drop.

## A gap is a question about one Wave

Serial numbers span Waves. Suppose your local copy covers a Wave up to serial 100, and the next live drop has serial 105.

| Previous serial in the frame | What you know | Next action |
| --- | --- | --- |
| 100 | This drop follows the last entry you have in this Wave. Other Waves can account for the jump. | Extend the known range. |
| 103 | The sender refers to a predecessor beyond the range you have. | Keep the newer observation and request the missing stretch of history. |

A [syncer](../crates/core/src/sync.rs) starts with the newest page. It uses `FIND_NEWER` above the newest covered range to catch up and `FIND_OLDER` below the oldest range to backfill. When two ranges leave a gap, the repair pass fetches pages between them. A range describes the surviving drops returned for that Wave. A missing integer in the global sequence is insufficient evidence of a missing drop.

When live sync reconnects, it also reads one page ending at the previous high serial. This catches recent edits even after a burst of new posts. If that page cannot be read, the store keeps the serial and the client reads the page later, also after a restart. New posts do not wait for it. A timeout, a busy or failing server (HTTP 408, 429 or 5xx) or an expired sign-in (401 or 403) never uses up the saved serial. After eight other failures during one run, such as a 404 or a page the client cannot decode, it gives up that page and reads the newest one, if there is a newer one. Failing pages take turns, so one of them does not hold up the others. The store keeps up to eight such serials for each wave. Beyond that it gives up the page with the fewest drops between its serial and the next one. For up to four missing drops, it checks each ID. A 404 or 410 removes the cached revision and allows a later page to bring it back. If a check times out or meets a busy or failing server, the client reads the page again later. A deletion event still removes the drop permanently. Changes farther back in history can remain unseen until that history is read again.

`Report.gaps_repaired` counts repair attempts. The syncer increments it before checking whether the number of ranges decreased. If the number stays the same, the call returns successfully with a gap still present. For example, a reply containing only serial 103 can extend the lower range to 103 while leaving 105 separate. Read [`Store::coverage`](../crates/core/src/store.rs) to determine which intervals actually joined.

[`LiveSync`](../crates/core/src/live.rs) treats a pushed drop without `prev_serial_no` as the next one only after a complete catch-up. If a catch-up fails, a referenced drop cannot be fetched or a drop frame cannot be read, the next such drop runs a catch-up before the known range grows. A drop with `prev_serial_no` is stored first. It then tries again what failed earlier, if the wait is over. The wait grows from 1 to 30 seconds. A page that still has to be read again is also tried after a new drop without that field. Its wait is separate: reading new posts or a `RESYNC_REQUIRED` frame does not shorten it, and a page added in the meantime waits, too. A reconnect catches up at once and, if that works, reads the pages without waiting. Without a new event nothing is tried again.

To recover edits that history after the cursor can miss, the 6529 adapter keeps up to 256 failed drop IDs in memory while it follows a Wave. It retries temporary lookup failures one at a time and doubles the delay from one second to a maximum of five minutes. It forgets an ID when every subscription that was open when the reference arrived has ended, or when it is given another account's token. A renewed token for the same account keeps the IDs. The result goes only to the subscriptions that were open when the reference arrived. One that opens later has its own history request, which can miss an edit of an older drop.

## Delivery from several sources

Client currently has two [transport adapters](../crates/transport/src/ports.rs). The [6529 adapter](../crates/transport/src/legacy.rs) reads service records through REST and WebSocket. The [relay adapter](../crates/transport/src/relay.rs) exchanges signed events using the client-relay protocol (CRP) over WebSocket. Neither implements the [peer and mailbox protocols proposed for 6529](https://github.com/6529-Collections/6529-p2p/blob/main/docs/6529-integration.md).

When the 6529 adapter is given another account's token, the delivery manager discards the events that are still waiting from the previous account. Switching back before they are read keeps them. Items the manager could not save yet, its cursors and its store are not separated by account. A host that needs that separation uses one manager and store per account.

The [delivery manager](../crates/transport/src/manager.rs) keeps a cursor per source and Wave. It can resume a stream at that source's position. If a source reports a gap, requests a resync or cannot replay from the cursor, the manager turns to history. If a history request fails, the manager repeats it from the same place, after a delay that grows from 1 to 30 seconds. Newer posts that arrive in the meantime do not move that starting point. A cursor from one relay has no meaning at a different relay.

If the store cannot save an item or a deletion, the manager keeps it in memory and tries again after a delay that grows from 1 to 30 seconds. An older revision of a drop neither replaces nor clears a newer one that is waiting. A restart loses these waiting writes.

The manager recognizes a signed event by its ID and a service drop by its ID and revision. A receipt can link an event to the service drop it produced. Even when several relays agree on the contents of an event, Client checks the author’s signature and the grant for the signing device.

## Event ordering and materialization

The [event verifier](../crates/events/src/verify.rs) checks the event against a device grant. The [delivery manager](../crates/transport/src/manager.rs) also checks for revocations its rights source knows about. Deciding whether the author was entitled to participate in a particular Wave requires the Wave’s membership history as well.

The [merge rules](../crates/events/src/merge.rs) below apply to the interim v1 format. In this format, edits, removals and reactions refer to a drop by the identifier assigned by the 6529 service. Peers that create drops independently need a way to agree on those references without waiting for the service.

| Operation | v1 resolution rule |
| --- | --- |
| Edit | Select the maximum of the original post and its author’s valid edits under the order `(claimedTime, eventId)`. |
| Removal | An author tombstone hides the entire drop, including later edits. |
| Reaction | Select the last reaction per principal and drop. Count it only if active and ordered after the displayed version. |

An edit invalidates earlier endorsements. A v1 reaction carries no explicit version identifier, so an edit and a reaction from different clocks can be ordered differently from what the reacting user observed. The service's reaction state remains authoritative for this case.

## Persistence boundary

[`MemorySink`](../crates/transport/src/sink.rs) indexes signed events by Wave and the pair of claimed time and event ID. `StoreSink` delegates service records to the SQLite store. For signed event envelopes its `put` method returns false and its `events_in` query returns an empty vector. The manager also holds its own cursors and signed-event outbox in memory. The service outbox described above has a separate persistence model.

## What a change of relay would require

Suppose a phone accepts a drop directly from its author but disconnects before the author receives a receipt. The author retries through a mailbox. By the time the phone downloads the second copy, the app has restarted.

The phone needs to recognize the original operation, check whether the retry is still authorized and return the earlier result without applying the drop twice. The [P2P integration plan](https://github.com/6529-Collections/6529-p2p/blob/main/docs/6529-integration.md) proposes saving the message, receipt and any resulting encrypted group state together. The in-memory record above would disappear on restart, so the current conformance suite can only demonstrate part of this behavior.

## Reproduce the failure cases

The [build prerequisites](../README.md#build-and-try-it) are enough for these checks. Run them from the repository root.

```sh
cargo test --locked -p client-core outbox
cargo test --locked -p client-transport --test conformance
cargo test --locked -p client-events --test interim_v1_vectors
```

Look for `retries_resend_the_identical_body` and `the_creation_frame_can_settle_first` in the first run. The [conformance suite](../crates/transport/tests/conformance.rs) tests recovery from an expired cursor with mock relays and exercises the service adapter against a fake server. It gives no estimate of live network latency.
