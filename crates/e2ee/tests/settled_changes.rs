//! Own changes that are accepted, refused or never sent, across pruned logs,
//! suite moves, removal, storage faults and backups. Synthetic data only.

mod support;

use client_e2ee::api::LogItemType;
use client_e2ee::backup::BackupManager;
use client_e2ee::media::Media;
use client_e2ee::records::{
    ConversationKind, E2EE_CIPHERSUITE_AES128, E2EE_CIPHERSUITE_AES256, GroupStatus, StoredMessage,
};
use client_e2ee::store::E2eeStore;
use client_e2ee::{Engine, EngineStatus};
use support::backup::BackupServer;
use support::*;

const SECRET: &str = "synthetic-secret-text";
const SEND: &str = "e2ee/groups/:g/messages";

fn ready(w: &World, keys: &StateKeyFactory, user: &User, name: &str) -> Device {
    let mut d = w.device(user, name, keys);
    d.engine.enroll().unwrap();
    assert_eq!(d.engine.status(), EngineStatus::Ready);
    d
}

fn message(e: &Engine, g: &str, id: &str) -> StoredMessage {
    e.messages(g).into_iter().find(|m| m.id == id).unwrap()
}

fn shown(d: &Device, g: &str, id: &str) -> impl PartialEq + std::fmt::Debug + use<> {
    let m = message(&d.engine, g, id);
    (
        m.text,
        m.mentions,
        m.attachments.len(),
        m.reply,
        m.edited_at,
        m.deleted,
        m.reactions,
        m.pending,
    )
}

fn offline(w: &World, on: bool) {
    w.ds.state.lock().unwrap().sends_offline = on;
}

fn refuse_next(w: &World) {
    w.ds.state
        .lock()
        .unwrap()
        .fail_once
        .insert(SEND.into(), err(400, "E2EE_BAD_REQUEST"));
}

/// The stored (decrypted) group records as JSON.
fn records(path: &std::path::Path, keys: &StateKeyFactory, profile: &str) -> String {
    let store = E2eeStore::open(path, keys.key(profile)).unwrap();
    serde_json::to_string(&store.groups().unwrap()).unwrap()
}

fn sync_all(w: &World, ds: &mut [&mut Device]) {
    for _ in 0..4 {
        for d in ds.iter_mut() {
            d.wake(&w.ds);
            d.engine.sync().unwrap();
        }
        w.clock.advance(120_000);
    }
}

struct Scene {
    w: World,
    keys: StateKeyFactory,
    alice: User,
    a1: Device,
    a2: Device,
    b: Device,
    g: String,
    id: String,
}

fn scene() -> Scene {
    let w = World::new();
    w.ds.state.lock().unwrap().attachments = true;
    let keys = StateKeyFactory::new();
    let (alice, bob) = (w.user("alice"), w.user("bob"));
    let mut a1 = ready(&w, &keys, &alice, "a1");
    let mut a2 = ready(&w, &keys, &alice, "a2");
    let mut b = ready(&w, &keys, &bob, "b1");
    let g = a1
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    sync_all(&w, &mut [&mut a1, &mut a2, &mut b]);
    let id = a1.engine.send(&g, SECRET, &["bob".into()], None).unwrap();
    sync_all(&w, &mut [&mut a1, &mut a2, &mut b]);
    Scene {
        w,
        keys,
        alice,
        a1,
        a2,
        b,
        g,
        id,
    }
}

fn agree(s: &mut Scene, id: &str) {
    sync_all(&s.w, &mut [&mut s.a1, &mut s.a2, &mut s.b]);
    assert_eq!(shown(&s.a2, &s.g, id), shown(&s.b, &s.g, id), "a2 vs bob");
    assert_eq!(shown(&s.a1, &s.g, id), shown(&s.b, &s.g, id), "a1 vs bob");
}

fn nothing_left(s: Scene) {
    let path = s.a1.path.clone();
    drop(s.a1);
    let r = records(&path, &s.keys, "alice");
    assert!(!r.contains("settled") && !r.contains("sentChanges"), "{r}");
}

// ---- service retention -------------------------------------------------

#[test]
fn control_an_unpruned_own_edit_gives_way_to_a_later_one() {
    let mut s = scene();
    s.a1.engine.edit(&s.g, &s.id, "older, from a1").unwrap();
    s.a2.engine.sync().unwrap();
    s.a2.engine.edit(&s.g, &s.id, "newer, from a2").unwrap();
    let id = s.id.clone();
    agree(&mut s, &id);
    nothing_left(s);
}

#[test]
fn a_pruned_own_edit_does_not_hide_later_ones() {
    let mut s = scene();
    s.a1.engine.edit(&s.g, &s.id, "older, from a1").unwrap();
    s.a2.engine.sync().unwrap();
    s.b.engine.sync().unwrap();
    s.a2.engine.edit(&s.g, &s.id, "newer, from a2").unwrap();
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Message, 1);
    let id = s.id.clone();
    agree(&mut s, &id);
}

#[test]
fn a_pruned_own_delete_leaves_no_text() {
    let mut s = scene();
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    s.a2.engine.sync().unwrap();
    s.b.engine.sync().unwrap();
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Message, 0);
    // Later traffic moves a1's cursor past the pruned seq.
    s.b.engine.send(&s.g, "later", &[], None).unwrap();
    let id = s.id.clone();
    agree(&mut s, &id);
    let path = s.a1.path.clone();
    drop(s.a1);
    assert!(!records(&path, &s.keys, "alice").contains(SECRET));
}

#[test]
fn a_pruned_tail_delete_needs_no_later_traffic_to_erase_the_snapshot() {
    let mut s = scene();
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Message, 0);
    s.a1.engine.sync().unwrap();
    let path = s.a1.path.clone();
    drop(s.a1);
    assert!(!records(&path, &s.keys, "alice").contains(SECRET));
}

/// An accepted edit and a later accepted delete of the same message, with
/// the edit not read back yet: its text must not stay in the record.
fn edit_then_delete(pruned: bool) {
    const EDITED: &str = "synthetic-edited-text";
    let mut s = scene();
    s.a1.engine.edit(&s.g, &s.id, EDITED).unwrap();
    if pruned {
        // Every other device has read it; the service then drops it.
        s.a2.engine.sync().unwrap();
        s.b.engine.sync().unwrap();
        s.w.ds
            .state
            .lock()
            .unwrap()
            .groups
            .prune_nth_last(&s.g, LogItemType::Message, 0);
    }
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    let path = s.a1.path.clone();
    drop(s.a1);
    let r = records(&path, &s.keys, "alice");
    assert!(!r.contains(SECRET), "original text kept");
    assert!(!r.contains(EDITED), "edited text kept");
    // The reopened device still agrees with the others.
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    assert!(message(&s.a1.engine, &s.g, &s.id).deleted);
    let id = s.id.clone();
    agree(&mut s, &id);
    assert!(message(&s.b.engine, &s.g, &id).deleted);
    nothing_left(s);
}

#[test]
fn control_a_delete_after_a_read_back_edit_leaves_no_text() {
    edit_then_delete(false);
}

#[test]
fn a_delete_after_a_pruned_unread_edit_leaves_no_text() {
    edit_then_delete(true);
}

/// a1's edit waits offline while a2 deletes the message. a1 restarts, reads
/// the delete, then sends its edit: that text must not stay in the record.
#[test]
fn an_edit_accepted_after_another_devices_delete_leaves_no_text() {
    const EDITED: &str = "synthetic-edited-text";
    let mut s = scene();
    offline(&s.w, true);
    s.a1.engine.edit(&s.g, &s.id, EDITED).unwrap();
    offline(&s.w, false);
    s.a2.engine.remove(&s.g, &s.id).unwrap();
    let path = s.a1.path.clone();
    drop(s.a1);
    s.w.clock.advance(60_000);
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    s.a1.engine.sync().unwrap();
    assert!(message(&s.a1.engine, &s.g, &s.id).deleted);
    drop(s.a1);
    assert!(
        !records(&path, &s.keys, "alice").contains(EDITED),
        "edited text kept"
    );
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    let id = s.id.clone();
    agree(&mut s, &id);
    nothing_left(s);
}

/// Deleting one message leaves an unread edit of another one alone.
#[test]
fn control_a_delete_keeps_a_pruned_unread_edit_of_another_message() {
    const EDITED: &str = "synthetic-edited-text";
    let mut s = scene();
    let other = s.a1.engine.send(&s.g, "other", &[], None).unwrap();
    sync_all(&s.w, &mut [&mut s.a1, &mut s.a2, &mut s.b]);
    s.a1.engine.edit(&s.g, &other, EDITED).unwrap();
    s.a2.engine.sync().unwrap();
    s.b.engine.sync().unwrap();
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Message, 0);
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    let path = s.a1.path.clone();
    drop(s.a1);
    assert!(records(&path, &s.keys, "alice").contains(EDITED));
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    agree(&mut s, &other);
    assert_eq!(message(&s.a1.engine, &s.g, &other).text, EDITED);
    nothing_left(s);
}

/// a1's own next edit stays hidden on a1 too.
#[test]
fn a_pruned_own_edit_does_not_hide_the_next_own_edit() {
    let mut s = scene();
    s.a1.engine.edit(&s.g, &s.id, "older, from a1").unwrap();
    s.a2.engine.sync().unwrap();
    s.b.engine.sync().unwrap();
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Message, 0);
    s.a1.engine.edit(&s.g, &s.id, "newest, from a1").unwrap();
    let id = s.id.clone();
    agree(&mut s, &id);
}

/// The first device back removes the inactive devices. Even if the
/// sender was removed, its accepted deletion must survive log pruning.
#[test]
fn a_pruned_deletion_survives_91_days_away() {
    for first in ["a1", "a2", "bob"] {
        let mut s = scene();
        s.a1.engine.remove(&s.g, &s.id).unwrap();
        s.a2.engine.sync().unwrap();
        s.b.engine.sync().unwrap();
        s.w.clock.advance(91 * 24 * 3_600_000);
        {
            let mut st = s.w.ds.state.lock().unwrap();
            st.groups.prune_nth_last(&s.g, LogItemType::Message, 0);
            st.groups.prune_nth_last(&s.g, LogItemType::Message, 1);
        }
        for _ in 0..4 {
            let d = match first {
                "a1" => &mut s.a1,
                "a2" => &mut s.a2,
                _ => &mut s.b,
            };
            d.engine.sync().unwrap();
            s.w.clock.advance(120_000);
        }
        sync_all(&s.w, &mut [&mut s.a1, &mut s.a2, &mut s.b]);
        for (name, d) in [("a1", &s.a1), ("a2", &s.a2), ("bob", &s.b)] {
            let expected = if name == first {
                GroupStatus::Active
            } else {
                GroupStatus::Removed
            };
            assert_eq!(
                d.engine.conversation(&s.g).unwrap().status,
                expected,
                "{name}"
            );
        }
        let path = s.a1.path.clone();
        drop(s.a1);
        assert!(
            !records(&path, &s.keys, "alice").contains(SECRET),
            "{first}"
        );
    }
}

// ---- cipher suite move -------------------------------------------------

fn delete_then_move(sent: bool, read_back: bool) {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let alice = w.user("alice");
    let mut a = w.device_on(&alice, "a1", &keys, E2EE_CIPHERSUITE_AES128);
    a.engine.enroll().unwrap();
    let mut b = w.device_on(&w.user("bob"), "b1", &keys, E2EE_CIPHERSUITE_AES128);
    b.engine.enroll().unwrap();
    let g = a
        .engine
        .create_conversation(&["bob".into()], ConversationKind::Dm, None)
        .unwrap();
    let id = a.engine.send(&g, SECRET, &[], None).unwrap();
    sync_all(&w, &mut [&mut a, &mut b]);
    offline(&w, !sent);
    a.engine.remove(&g, &id).unwrap();
    offline(&w, false);
    if read_back {
        a.engine.sync().unwrap();
    }
    b.engine.sync().unwrap();
    assert_eq!(message(&b.engine, &g, &id).deleted, sent);
    let path = a.path.clone();
    drop(a);
    let mut a = w.device_on(&alice, "a1", &keys, E2EE_CIPHERSUITE_AES256);
    assert_eq!(
        a.engine.conversation(&g).unwrap().status,
        GroupStatus::Superseded
    );
    a.engine.enroll().unwrap();
    for _ in 0..3 {
        a.engine.sync().unwrap();
        w.clock.advance(120_000);
    }
    let m = message(&a.engine, &g, &id);
    // An unsent delete never happened for anyone else: it is undone.
    assert_eq!((m.deleted, m.text.is_empty()), (sent, sent));
    drop(a);
    let r = records(&path, &keys, "alice");
    assert!(!r.contains("settled") && !r.contains("sentChanges"), "{r}");
}

#[test]
fn control_a_delete_read_back_before_a_suite_move_leaves_no_text() {
    delete_then_move(true, true);
}

#[test]
fn an_accepted_delete_leaves_no_text_after_a_suite_move() {
    delete_then_move(true, false);
}

#[test]
fn an_unsent_delete_is_undone_by_a_suite_move() {
    delete_then_move(false, false);
}

// ---- membership --------------------------------------------------------

/// Carol's edit is queued offline; she is removed, then added back.
fn removed_with_a_queued_edit(rejoin: bool, refuse: bool) {
    let w = World::new();
    let keys = StateKeyFactory::new();
    let mut a = ready(&w, &keys, &w.user("alice"), "a1");
    let mut b = ready(&w, &keys, &w.user("bob"), "b1");
    let mut c = ready(&w, &keys, &w.user("carol"), "c1");
    let g = a
        .engine
        .create_conversation(
            &["bob".into(), "carol".into()],
            ConversationKind::Group,
            Some("Team"),
        )
        .unwrap();
    sync_all(&w, &mut [&mut a, &mut b, &mut c]);
    let id = c.engine.send(&g, SECRET, &[], None).unwrap();
    sync_all(&w, &mut [&mut a, &mut b, &mut c]);
    offline(&w, true);
    c.engine.edit(&g, &id, "queued").unwrap();
    offline(&w, false);
    a.engine.remove_member(&g, "carol").unwrap();
    sync_all(&w, &mut [&mut a, &mut b, &mut c]);
    assert_eq!(
        c.engine.conversation(&g).unwrap().status,
        GroupStatus::Removed
    );
    if rejoin {
        a.engine.add_members(&g, &["carol".into()]).unwrap();
        if refuse {
            refuse_next(&w);
        }
        c.wake(&w.ds);
        c.engine.sync().unwrap();
        w.clock.advance(120_000);
        c.engine.sync().unwrap();
        assert!(w.ds.state.lock().unwrap().fail_once.is_empty(), "refused");
        sync_all(&w, &mut [&mut a, &mut b, &mut c]);
        assert_eq!(
            c.engine.conversation(&g).unwrap().status,
            GroupStatus::Active
        );
    }
    assert_eq!(
        message(&c.engine, &g, &id).text,
        message(&b.engine, &g, &id).text,
        "carol vs bob"
    );
}

#[test]
fn a_queued_edit_is_undone_on_removal() {
    removed_with_a_queued_edit(false, false);
}

#[test]
fn a_queued_edit_is_sent_after_rejoining() {
    removed_with_a_queued_edit(true, false);
}

#[test]
fn a_queued_edit_refused_after_rejoining_is_undone() {
    removed_with_a_queued_edit(true, true);
}

/// Bob deletes his message (accepted, not read back), then leaves.
#[test]
fn an_accepted_unread_delete_then_leave_leaves_no_text() {
    let mut s = scene();
    let text = "bob-synthetic-secret";
    let id = s.b.engine.send(&s.g, text, &[], None).unwrap();
    s.b.engine.sync().unwrap();
    s.b.engine.remove(&s.g, &id).unwrap();
    s.b.engine.leave(&s.g).unwrap();
    assert!(message(&s.b.engine, &s.g, &id).deleted);
    let path = s.b.path.clone();
    drop(s.b);
    assert!(!records(&path, &s.keys, "bob").contains(text));
}

/// A delete is queued when the conversation stops being readable (a pruned
/// commit: "epoch-gap"). It can never be sent, nor its target settle.
#[test]
fn a_queued_delete_in_an_invalid_conversation() {
    let mut s = scene();
    offline(&s.w, true);
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    offline(&s.w, false);
    let mut a3 = ready(&s.w, &s.keys, &s.alice, "a3");
    sync_all(&s.w, &mut [&mut s.a2, &mut s.b, &mut a3]);
    let mut a4 = ready(&s.w, &s.keys, &s.alice, "a4");
    sync_all(&s.w, &mut [&mut s.a2, &mut s.b, &mut a4]);
    s.w.ds
        .state
        .lock()
        .unwrap()
        .groups
        .prune_nth_last(&s.g, LogItemType::Entry, 1);
    for _ in 0..3 {
        s.a1.engine.sync().unwrap();
        s.w.clock.advance(120_000);
    }
    assert_eq!(
        s.a1.engine.conversation(&s.g).unwrap().status,
        GroupStatus::Invalid
    );
    let (own, bob) = (shown(&s.a1, &s.g, &s.id), shown(&s.b, &s.g, &s.id));
    assert_eq!(own, bob, "a1 vs bob");
}

// ---- storage faults, versions ------------------------------------------

/// Every write of one table fails for a while, then the engine goes on, or
/// is reopened.
#[test]
fn a_failed_checkpoint_keeps_devices_equal() {
    for table in ["groups", "messages"] {
        for reading in [false, true] {
            for reopen in [false, true] {
                let mut s = scene();
                s.a2.engine.edit(&s.g, &s.id, "from a2").unwrap();
                if reading {
                    s.w.ds.stale_log_once("alice");
                    s.a1.engine.edit(&s.g, &s.id, "from a1").unwrap();
                    // Something new to read, so the sync has to write.
                    s.b.engine.sync().unwrap();
                    s.b.engine.react(&s.g, &s.id, "👍", true).unwrap();
                }
                let db = rusqlite::Connection::open(&s.a1.path).unwrap();
                for op in ["INSERT", "UPDATE", "DELETE"] {
                    db.execute_batch(&format!(
                        "CREATE TRIGGER t{op} BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT, 'full'); END;"
                    ))
                    .unwrap();
                }
                let failed = if reading {
                    // `sync` records one group's failure and goes on.
                    s.a1.engine.sync_group(&s.g).is_err()
                } else {
                    s.a1.engine.edit(&s.g, &s.id, "from a1").is_err()
                };
                assert!(failed, "{table}: the write fault was not hit");
                db.execute_batch(
                    "DROP TRIGGER tINSERT; DROP TRIGGER tUPDATE; DROP TRIGGER tDELETE;",
                )
                .unwrap();
                drop(db);
                if reopen {
                    drop(s.a1);
                    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
                }
                let id = s.id.clone();
                agree(&mut s, &id);
                // Memory may be ahead of the disk: a reopened device reads on.
                drop(s.a1);
                s.a1 = s.w.device(&s.alice, "a1", &s.keys);
                agree(&mut s, &id);
                nothing_left(s);
            }
        }
    }
}

#[test]
fn a_lost_answer_then_a_restart_keeps_order() {
    let mut s = scene();
    s.a2.engine.edit(&s.g, &s.id, "from a2").unwrap();
    s.w.ds.lose_next_answer(SEND);
    s.a1.engine.remove(&s.g, &s.id).unwrap();
    drop(s.a1);
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    let id = s.id.clone();
    agree(&mut s, &id);
    assert!(message(&s.b.engine, &s.g, &id).deleted);
    nothing_left(s);
}

/// An older build drops the fields when it rewrites a record; the newer
/// build then opens it with an own edit not read back.
#[test]
fn a_record_stripped_by_an_older_build_opens_and_recovers_with_the_next_edit() {
    let mut s = scene();
    s.a1.engine.edit(&s.g, &s.id, "from a1").unwrap();
    let path = s.a1.path.clone();
    drop(s.a1);
    let mut store = E2eeStore::open(&path, s.keys.key("alice")).unwrap();
    let groups = store
        .groups()
        .unwrap()
        .into_iter()
        .map(|g| {
            let mut v = serde_json::to_value(g).unwrap();
            let o = v.as_object_mut().unwrap();
            o.remove("settled");
            o.remove("sentChanges");
            serde_json::from_value(v).unwrap()
        })
        .collect();
    let expected_version = Some(store.state_version().unwrap());
    store
        .write_batch(&client_e2ee::store::Batch {
            expected_version,
            groups,
            ..Default::default()
        })
        .unwrap();
    drop(store);
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    let id = s.id.clone();
    agree(&mut s, &id);
    s.a2.engine.edit(&s.g, &s.id, "from a2").unwrap();
    agree(&mut s, &id);
    nothing_left(s);
}

#[test]
fn an_epoch_change_under_pending_changes_keeps_order() {
    let mut s = scene();
    offline(&s.w, true);
    s.a1.engine.edit(&s.g, &s.id, "one").unwrap();
    s.w.clock.advance(1);
    s.a1.engine.react(&s.g, &s.id, "🔥", true).unwrap();
    offline(&s.w, false);
    let mut a3 = ready(&s.w, &s.keys, &s.alice, "a3");
    s.a2.engine.sync().unwrap();
    s.a2.engine.edit(&s.g, &s.id, "from a2").unwrap();
    a3.engine.sync().unwrap();
    let id = s.id.clone();
    agree(&mut s, &id);
    assert_eq!(message(&s.b.engine, &s.g, &id).text, "one");
    nothing_left(s);
}

// ---- several changes, content kinds ------------------------------------

#[test]
fn only_the_middle_change_is_refused() {
    for last in ["edit", "delete", "react"] {
        let mut s = scene();
        offline(&s.w, true);
        s.a1.engine.edit(&s.g, &s.id, "first").unwrap();
        s.w.clock.advance(1);
        s.a1.engine.edit(&s.g, &s.id, "refused").unwrap();
        s.w.clock.advance(1);
        match last {
            "edit" => s.a1.engine.edit(&s.g, &s.id, "third").unwrap(),
            "delete" => s.a1.engine.remove(&s.g, &s.id).unwrap(),
            _ => s.a1.engine.react(&s.g, &s.id, "🔥", true).unwrap(),
        }
        offline(&s.w, false);
        s.a2.engine.edit(&s.g, &s.id, "from a2").unwrap();
        s.b.engine.sync().unwrap();
        s.b.engine.react(&s.g, &s.id, "👍", true).unwrap();
        s.w.ds.state.lock().unwrap().refuse_sends = [false, true, false].into();
        let id = s.id.clone();
        agree(&mut s, &id);
        assert!(s.w.ds.state.lock().unwrap().refuse_sends.is_empty());
        let m = message(&s.b.engine, &s.g, &id);
        match last {
            "edit" => assert_eq!(m.text, "third"),
            "delete" => assert!(m.deleted),
            _ => assert!(m.text == "first" && m.reactions.len() == 2),
        }
        nothing_left(s);
    }
}

#[test]
fn a_refused_delete_restores_attachment_reply_and_mentions() {
    let mut s = scene();
    let media = Media {
        bytes: vec![7; 3000],
        mime: "image/png".into(),
        name: "n.png".into(),
        width: Some(4),
        height: Some(4),
    };
    s.a1.engine
        .send_media(&s.g, "pic", &["bob".into()], Some(&s.id), &[media])
        .unwrap();
    let id =
        s.a1.engine
            .messages(&s.g)
            .into_iter()
            .find(|m| m.text == "pic")
            .unwrap()
            .id;
    refuse_next(&s.w);
    let _ = s.a1.engine.remove(&s.g, &id);
    agree(&mut s, &id);
    let m = message(&s.a1.engine, &s.g, &id);
    assert_eq!((m.attachments.len(), m.mentions.len()), (1, 1));
    assert_eq!(m.reply.as_deref(), Some(s.id.as_str()));
    let blob = m.attachments[0].blob.clone();
    let got = s.a1.engine.get_attachment(&s.g, &id, &blob).unwrap();
    assert_eq!(got.as_bytes(), &[7; 3000][..]);
    nothing_left(s);
}

#[test]
fn changes_to_an_unsent_message() {
    for (refused, restart) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut s = scene();
        offline(&s.w, true);
        let id = s.a1.engine.send(&s.g, "new", &[], None).unwrap();
        s.w.clock.advance(1);
        s.a1.engine.edit(&s.g, &id, "edited unsent").unwrap();
        s.w.clock.advance(1);
        s.a1.engine.react(&s.g, &id, "🔥", true).unwrap();
        s.w.clock.advance(1);
        if restart {
            drop(s.a1);
            s.a1 = s.w.device(&s.alice, "a1", &s.keys);
        }
        offline(&s.w, false);
        s.w.clock.advance(120_000);
        if refused {
            s.w.ds.state.lock().unwrap().refuse_sends = [true].into();
            sync_all(&s.w, &mut [&mut s.a1, &mut s.a2, &mut s.b]);
            for d in [&s.a1, &s.a2, &s.b] {
                assert!(d.engine.messages(&s.g).iter().all(|m| m.id != id));
            }
        } else {
            agree(&mut s, &id);
            assert_eq!(message(&s.b.engine, &s.g, &id).text, "edited unsent");
        }
        nothing_left(s);
    }
}

#[test]
fn the_maps_stay_small_over_many_changes() {
    let mut s = scene();
    for i in 0..60 {
        s.a1.engine.edit(&s.g, &s.id, &format!("edit {i}")).unwrap();
        s.w.clock.advance(1);
    }
    let path = s.a1.path.clone();
    drop(s.a1);
    let store = E2eeStore::open(&path, s.keys.key("alice")).unwrap();
    let v = serde_json::to_value(store.groups().unwrap()).unwrap();
    let n = |k: &str| v[0][k].as_object().map_or(0, |m| m.len());
    assert!(n("sentChanges") <= 1 && n("settled") <= 1);
    drop(store);
    s.a1 = s.w.device(&s.alice, "a1", &s.keys);
    let id = s.id.clone();
    agree(&mut s, &id);
    nothing_left(s);
}

// ---- backup ------------------------------------------------------------

/// A backup is made while a change is queued; the service then refuses it.
fn backup_during(delete: bool) {
    let mut s = scene();
    let server = BackupServer::new(s.w.clock.clone());
    offline(&s.w, true);
    if delete {
        s.a1.engine.remove(&s.g, &s.id).unwrap();
    } else {
        s.a1.engine.edit(&s.g, &s.id, "never accepted").unwrap();
    }
    let mut m1 = BackupManager::new(Box::new(server.client("alice")));
    m1.refresh(&mut s.a1.engine).unwrap();
    let code = m1.prepare_backup(&s.a1.engine).unwrap();
    m1.confirm_backup(&mut s.a1.engine, &code).unwrap();
    let mut a3 = ready(&s.w, &s.keys, &s.alice, "a3");
    let mut m3 = BackupManager::new(Box::new(server.client("alice")));
    m3.refresh(&mut a3.engine).unwrap();
    m3.restore(&mut a3.engine, &code.code).unwrap();
    offline(&s.w, false);
    refuse_next(&s.w);
    s.w.clock.advance(120_000);
    s.a1.engine.sync().unwrap();
    assert!(s.w.ds.state.lock().unwrap().fail_once.is_empty());
    sync_all(&s.w, &mut [&mut s.a1, &mut s.a2, &mut s.b, &mut a3]);
    assert_eq!(
        shown(&a3, &s.g, &s.id),
        shown(&s.b, &s.g, &s.id),
        "restored"
    );
    assert_eq!(shown(&s.a1, &s.g, &s.id), shown(&s.b, &s.g, &s.id), "a1");
}

#[test]
fn a_backup_does_not_carry_an_unaccepted_edit() {
    backup_during(false);
}

#[test]
fn a_backup_does_not_carry_an_unaccepted_delete() {
    backup_during(true);
}
