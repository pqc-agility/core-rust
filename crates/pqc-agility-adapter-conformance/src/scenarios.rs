//! The port scenarios of `adapter-scenarios-v1.json`, one function each.

use pqc_agility_core::crypto_core::KeyStatus;
use pqc_agility_core::engine::{
    BlindIndexMode, FieldPolicyRepository, KeyMetadataRepository, ReplayGuardStore, StoreErrorKind,
};
use pqc_agility_core::storage::{RecordPk, StoredValue};
use pqc_agility_core::wire::Channel;

use crate::{
    CHANNELS, Ctx, Outcome, StorageTarget, SubjectRoles, binding, ensure, field, policy, spec, st,
    stored, subject_key,
};

type MetaFn = fn(&Ctx<'_>, &dyn KeyMetadataRepository) -> Outcome;
type ReplayFn = fn(&Ctx<'_>, &dyn ReplayGuardStore) -> Outcome;
type SubjectFn = fn(&Ctx<'_>, SubjectRoles<'_>) -> Outcome;
type StorageFn = fn(&Ctx<'_>, &StorageTarget<'_>) -> Outcome;

pub(crate) fn metadata() -> Vec<(&'static str, MetaFn)> {
    vec![
        ("KM-01", km_01),
        ("KM-02", km_02),
        ("KM-03", km_03),
        ("KM-04", km_04),
    ]
}

pub(crate) fn replay() -> Vec<(&'static str, ReplayFn)> {
    vec![
        ("RG-01", rg_01),
        ("RG-02", rg_02),
        ("RG-03", rg_03),
        ("RG-04", rg_04),
        ("RG-05", rg_05),
    ]
}

pub(crate) fn subjects() -> Vec<(&'static str, SubjectFn)> {
    vec![
        ("DS-01", ds_01),
        ("DS-02", ds_02),
        ("DS-03", ds_03),
        ("DS-04", ds_04),
        ("DS-05", ds_05),
        ("DS-06", ds_06),
        ("DS-07", ds_07),
        ("DS-08", ds_08),
        ("EK-01", ek_01),
        ("EK-02", ek_02),
    ]
}

pub(crate) fn storage() -> Vec<(&'static str, StorageFn)> {
    vec![
        ("SB-01", sb_01),
        ("SB-02", sb_02),
        ("SB-03", sb_03),
        ("SB-04", sb_04),
        ("RS-01", rs_01),
    ]
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ----------------------------------------------------------------------------- key metadata

fn provision_versions(cx: &Ctx<'_>, org: Option<&str>, label: &str, n: u32) -> Outcome {
    for v in 1..=n {
        cx.fixture().provision(&binding(org, label, v), &spec())?;
    }
    Ok(())
}

fn km_01(cx: &Ctx<'_>, m: &dyn KeyMetadataRepository) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("km1")?;
    provision_versions(cx, Some(&org), &label, 3)?;
    let current = |m: &dyn KeyMetadataRepository| {
        st(m.current_version(Some(&org), &label), "current_version")
    };
    ensure(current(m)? == Some(3), || {
        "highest active version is 3".into()
    })?;
    cx.fixture()
        .set_status(&binding(Some(&org), &label, 3), KeyStatus::Disabled)?;
    ensure(current(m)? == Some(2), || {
        "after disabling 3, current is 2".into()
    })?;
    cx.fixture().set_status(
        &binding(Some(&org), &label, 2),
        KeyStatus::VerifyDecryptOnly,
    )?;
    cx.fixture()
        .set_status(&binding(Some(&org), &label, 1), KeyStatus::Disabled)?;
    let c = current(m)?;
    ensure(c.is_none(), || format!("no active version, got {c:?}"))
}

fn km_02(cx: &Ctx<'_>, m: &dyn KeyMetadataRepository) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("km2")?;
    provision_versions(cx, Some(&org), &label, 4)?;
    for (v, s) in [
        (1, KeyStatus::Disabled),
        (2, KeyStatus::VerifyDecryptOnly),
        (3, KeyStatus::CompromisedRevoked),
    ] {
        cx.fixture()
            .set_status(&binding(Some(&org), &label, v), s)?;
    }
    let usable = st(m.usable_versions(Some(&org), &label), "usable_versions")?;
    ensure(usable == [2, 4], || {
        format!("usable versions {usable:?}, expected [2, 4]")
    })
}

fn km_03(cx: &Ctx<'_>, m: &dyn KeyMetadataRepository) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("km3")?;
    let b = binding(Some(&org), &label, 1);
    cx.fixture().provision(&b, &spec())?;
    let e = st(m.encryption_key(&b), "encryption_key")?.ok_or("no encryption record")?;
    ensure(
        e.binding == b
            && e.status == KeyStatus::Active
            && e.cipher == "AES-256-CTR"
            && e.kem_algorithm.is_none()
            && e.secret_key_ref.is_some(),
        || format!("encryption record {e:?}"),
    )?;
    let s = st(m.signature_key(&b), "signature_key")?.ok_or("no signature record")?;
    ensure(
        s.binding == b && s.status == KeyStatus::Active && s.algorithm == "HMAC-SHA512",
        || format!("signature record {s:?}"),
    )?;
    let i = st(m.blind_index_key(&b), "blind_index_key")?.ok_or("no blind-index record")?;
    ensure(
        i.binding == b && i.algorithm == "HMAC-SHA512" && !i.key_ref.is_empty(),
        || format!("blind-index record {i:?}"),
    )?;
    let unknown = binding(Some(&org), &label, 99);
    ensure(
        st(m.encryption_key(&unknown), "encryption_key")?.is_none()
            && st(m.signature_key(&unknown), "signature_key")?.is_none()
            && st(m.blind_index_key(&unknown), "blind_index_key")?.is_none(),
        || "an unknown version returns nothing".into(),
    )
}

fn km_04(cx: &Ctx<'_>, m: &dyn KeyMetadataRepository) -> Outcome {
    let (org_a, org_b) = (cx.uuid()?, cx.uuid()?);
    let tenant = cx.label("km4t")?;
    let app = cx.label("km4a")?;
    cx.fixture()
        .provision(&binding(Some(&org_a), &tenant, 1), &spec())?;
    cx.fixture().provision(&binding(None, &app, 1), &spec())?;
    let cur = |org: Option<&str>, l: &str| st(m.current_version(org, l), "current_version");
    ensure(cur(Some(&org_a), &tenant)? == Some(1), || {
        "tenant label visible to its org".into()
    })?;
    ensure(cur(Some(&org_b), &tenant)?.is_none(), || {
        "tenant label visible to another org".into()
    })?;
    ensure(cur(None, &tenant)?.is_none(), || {
        "tenant label visible to application scope".into()
    })?;
    ensure(cur(None, &app)? == Some(1), || {
        "application label visible to application scope".into()
    })?;
    ensure(cur(Some(&org_a), &app)?.is_none(), || {
        "application label visible to a tenant".into()
    })?;
    ensure(
        st(
            m.encryption_key(&binding(Some(&org_b), &tenant, 1)),
            "encryption_key",
        )?
        .is_none(),
        || "tenant record readable under another org".into(),
    )
}

// ----------------------------------------------------------------------------- field policies

pub(crate) fn fp_01(cx: &Ctx<'_>, p: &dyn FieldPolicyRepository) -> Outcome {
    let service = cx.label("svc")?;
    let other = cx.label("svc")?;
    let label = cx.label("fp")?;
    cx.fixture().provision(&binding(None, &label, 1), &spec())?;
    cx.fixture()
        .put_field_policy(&service, "customers", "email", &policy(&label))?;
    let found = st(p.find(&service, "customers", "email"), "find")?.ok_or("policy not found")?;
    ensure(
        found.key_label == label && found.blind_index == BlindIndexMode::Standalone && found.active,
        || format!("policy {found:?}"),
    )?;
    ensure(
        st(p.find(&service, "customers", "phone"), "find")?.is_none()
            && st(p.find(&service, "orders", "email"), "find")?.is_none()
            && st(p.find(&other, "customers", "email"), "find")?.is_none(),
        || "a policy matched another service, table, or column".into(),
    )
}

// ----------------------------------------------------------------------------- replay guard

fn rg_01(cx: &Ctx<'_>, r: &dyn ReplayGuardStore) -> Outcome {
    let (sender, id) = (cx.uuid()?, cx.uuid()?);
    let later = now_ms().saturating_add(60_000);
    ensure(!st(r.seen(&sender, Channel::B2b, &id), "seen")?, || {
        "new id already seen".into()
    })?;
    ensure(
        st(r.record(&sender, Channel::B2b, &id, later), "record")?,
        || "first record failed".into(),
    )?;
    ensure(st(r.seen(&sender, Channel::B2b, &id), "seen")?, || {
        "recorded id not seen".into()
    })?;
    ensure(
        !st(r.record(&sender, Channel::B2b, &id, later), "record")?,
        || "second record accepted".into(),
    )?;
    // Seen does not depend on the expiry time.
    let old = cx.uuid()?;
    ensure(
        st(r.record(&sender, Channel::B2b, &old, 1), "record")?
            && st(r.seen(&sender, Channel::B2b, &old), "seen")?,
        || "an entry with a past expiry is not seen".into(),
    )
}

fn rg_02(cx: &Ctx<'_>, r: &dyn ReplayGuardStore) -> Outcome {
    let (a, b, id) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let later = now_ms().saturating_add(60_000);
    let [c1, c2] = CHANNELS;
    st(r.record(&a, c1, &id, later), "record")?;
    ensure(
        !st(r.seen(&b, c1, &id), "seen")? && !st(r.seen(&a, c2, &id), "seen")?,
        || "id seen under another sender or channel".into(),
    )?;
    ensure(
        st(r.record(&b, c1, &id, later), "record")? && st(r.record(&a, c2, &id, later), "record")?,
        || "id under another sender or channel refused".into(),
    )
}

fn rg_03(cx: &Ctx<'_>, r: &dyn ReplayGuardStore) -> Outcome {
    let (sender, session) = (cx.uuid()?, cx.uuid()?);
    let last = || {
        st(
            r.last_sequence(&sender, Channel::Ws, &session, 0),
            "last_sequence",
        )
    };
    let adv = |s: u64| {
        st(
            r.advance_sequence(&sender, Channel::Ws, &session, 0, s),
            "advance_sequence",
        )
    };
    ensure(last()?.is_none(), || "new session has a sequence".into())?;
    ensure(adv(5)?, || "first sequence refused".into())?;
    ensure(last()? == Some(5), || "last sequence not 5".into())?;
    ensure(!adv(5)? && !adv(3)?, || {
        "equal or lower sequence accepted".into()
    })?;
    ensure(adv(9)? && last()? == Some(9), || {
        "greater sequence refused".into()
    })
}

fn rg_04(cx: &Ctx<'_>, r: &dyn ReplayGuardStore) -> Outcome {
    let (a, b, s1, s2) = (cx.uuid()?, cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let adv = |sender: &str, ch: Channel, session: &str, stream: u64, seq: u64| {
        st(
            r.advance_sequence(sender, ch, session, stream, seq),
            "advance_sequence",
        )
    };
    adv(&a, Channel::Wt, &s1, 1, 10)?;
    ensure(
        adv(&a, Channel::Wt, &s1, 2, 1)?
            && adv(&a, Channel::Wt, &s2, 1, 1)?
            && adv(&b, Channel::Wt, &s1, 1, 1)?
            && adv(&a, Channel::Ws, &s1, 1, 1)?,
        || "a sequence leaked across stream, session, sender, or channel".into(),
    )?;
    let last = st(r.last_sequence(&a, Channel::Wt, &s1, 1), "last_sequence")?;
    ensure(last == Some(10), || format!("stream 1 sequence {last:?}"))
}

fn rg_05(cx: &Ctx<'_>, r: &dyn ReplayGuardStore) -> Outcome {
    const WORKERS: usize = 8;
    let (sender, id, session) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let later = now_ms().saturating_add(60_000);
    let results: Vec<(StoreOutcome, StoreOutcome)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..WORKERS)
            .map(|_| {
                scope.spawn(|| {
                    (
                        r.record(&sender, Channel::Webhook, &id, later)
                            .map_err(|e| e.message().to_string()),
                        r.advance_sequence(&sender, Channel::Ws, &session, 0, 7)
                            .map_err(|e| e.message().to_string()),
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (Err("worker panicked".into()), Err("worker panicked".into()))
                })
            })
            .collect()
    });
    let mut recorded = 0usize;
    let mut advanced = 0usize;
    for (rec, adv) in results {
        if rec? {
            recorded = recorded.saturating_add(1);
        }
        if adv? {
            advanced = advanced.saturating_add(1);
        }
    }
    ensure(recorded == 1 && advanced == 1, || {
        format!("{recorded} records and {advanced} advances succeeded; expected exactly one each")
    })
}

type StoreOutcome = Result<bool, String>;

// ----------------------------------------------------------------------------- error kinds

/// A missing grant is reported as `Refused`, not as an outage: the runtime role may not place a
/// legal hold. Not applicable when the adapter does not split privileges (one implementation for
/// every role).
fn ek_01(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    if std::ptr::addr_eq(s.runtime, s.erasure) {
        return Ok(());
    }
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let key = subject_key(cx, Some(&org), &subject, &cx.label("ek1")?, 1)?;
    ensure(st(s.runtime.insert(&key), "insert")?, || {
        "insert refused".into()
    })?;
    match s
        .runtime
        .set_legal_hold(Some(&org), &subject, Some("EK-01"))
    {
        Err(e) if e.kind() == StoreErrorKind::Refused => Ok(()),
        Err(e) => Err(format!(
            "kind {:?}, expected Refused: {}",
            e.kind(),
            e.message()
        )),
        Ok(n) => Err(format!("the runtime role placed a legal hold ({n} keys)")),
    }
}

/// A value longer than the store accepts is `InvalidInput` (fix the request, never retry),
/// whether the adapter checks it first or the database refuses it.
fn ek_02(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let key = subject_key(cx, Some(&org), &subject, &"l".repeat(300), 1)?;
    match s.runtime.insert(&key) {
        Err(e) if e.kind() == StoreErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(format!(
            "kind {:?}, expected InvalidInput: {}",
            e.kind(),
            e.message()
        )),
        Ok(_) => Err("a 300-character key_label was stored".into()),
    }
}

// ----------------------------------------------------------------------------- subject keys

fn ds_01(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let label = cx.label("ds1")?;
    let first = subject_key(cx, Some(&org), &subject, &label, 1)?;
    ensure(st(s.runtime.insert(&first), "insert")?, || {
        "first insert refused".into()
    })?;
    let second = subject_key(cx, Some(&org), &subject, &label, 1)?;
    ensure(!st(s.runtime.insert(&second), "insert")?, || {
        "second insert accepted".into()
    })?;
    let found = st(s.runtime.find(Some(&org), &subject, &label), "find")?.ok_or("key not found")?;
    ensure(
        found.subject_key_id == first.subject_key_id
            && found.wrapped_key == first.wrapped_key
            && found.wrapping_key_version == 1
            && found.wrap_algorithm == first.wrap_algorithm
            && !found.legal_hold,
        || format!("stored key differs: {found:?}"),
    )
}

fn ds_02(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    const WORKERS: usize = 8;
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let label = cx.label("ds2")?;
    let keys = (0..WORKERS)
        .map(|_| subject_key(cx, Some(&org), &subject, &label, 1))
        .collect::<Result<Vec<_>, _>>()?;
    let results: Vec<StoreOutcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = keys
            .iter()
            .map(|k| scope.spawn(move || s.runtime.insert(k).map_err(|e| e.message().to_string())))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("worker panicked".into())))
            .collect()
    });
    let mut won = 0usize;
    for r in results {
        if r? {
            won = won.saturating_add(1);
        }
    }
    ensure(won == 1, || format!("{won} concurrent inserts succeeded"))?;
    let found = st(s.runtime.find(Some(&org), &subject, &label), "find")?.ok_or("key not found")?;
    ensure(
        keys.iter()
            .any(|k| k.subject_key_id == found.subject_key_id),
        || "stored key is none of the inserted ones".into(),
    )
}

fn ds_03(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, other_org, subject) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let (l1, l2) = (cx.label("ds3a")?, cx.label("ds3b")?);
    for (o, l) in [(&org, &l1), (&org, &l2), (&other_org, &l1)] {
        st(
            s.runtime.insert(&subject_key(cx, Some(o), &subject, l, 1)?),
            "insert",
        )?;
    }
    let all = st(
        s.runtime.find_for_subject(Some(&org), &subject),
        "find_for_subject",
    )?;
    let mut labels: Vec<&str> = all.iter().map(|k| k.key_label.as_str()).collect();
    labels.sort_unstable();
    let mut expected = vec![l1.as_str(), l2.as_str()];
    expected.sort_unstable();
    ensure(
        labels == expected
            && all
                .iter()
                .all(|k| k.org_id.as_deref() == Some(org.as_str())),
        || format!("keys of the subject: {labels:?}"),
    )
}

fn ds_04(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let label = cx.label("ds4")?;
    st(
        s.runtime
            .insert(&subject_key(cx, Some(&org), &subject, &label, 1)?),
        "insert",
    )?;
    let rewrapped = cx.random(40)?;
    ensure(
        st(
            s.provisioning
                .rewrap(Some(&org), &subject, &label, 1, 2, &rewrapped),
            "rewrap",
        )?,
        || "rewrap with the current version refused".into(),
    )?;
    let k = st(s.runtime.find(Some(&org), &subject, &label), "find")?.ok_or("key not found")?;
    ensure(
        k.wrapping_key_version == 2 && k.wrapped_key == rewrapped,
        || "rewrap not stored".into(),
    )?;
    let stale = cx.random(40)?;
    ensure(
        !st(
            s.provisioning
                .rewrap(Some(&org), &subject, &label, 1, 3, &stale),
            "rewrap",
        )?,
        || "rewrap with a stale expected version accepted".into(),
    )?;
    let k = st(s.runtime.find(Some(&org), &subject, &label), "find")?.ok_or("key not found")?;
    ensure(
        k.wrapping_key_version == 2 && k.wrapped_key == rewrapped,
        || "stale rewrap changed the key".into(),
    )
}

fn ds_05(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("ds5")?;
    for v in [1, 1, 1, 2] {
        st(
            s.runtime
                .insert(&subject_key(cx, Some(&org), &cx.uuid()?, &label, v)?),
            "insert",
        )?;
    }
    let two = st(
        s.provisioning.find_stale(Some(&org), &label, 2, 2),
        "find_stale",
    )?;
    let all = st(
        s.provisioning.find_stale(Some(&org), &label, 2, 10),
        "find_stale",
    )?;
    ensure(
        two.len() == 2
            && all.len() == 3
            && all
                .iter()
                .all(|k| k.wrapping_key_version == 1 && k.key_label == label),
        || {
            format!(
                "stale keys: {} with limit 2, {} in all",
                two.len(),
                all.len()
            )
        },
    )
}

fn ds_06(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let (l1, l2) = (cx.label("ds6a")?, cx.label("ds6b")?);
    for l in [&l1, &l2] {
        st(
            s.runtime
                .insert(&subject_key(cx, Some(&org), &subject, l, 1)?),
            "insert",
        )?;
    }
    let held = st(
        s.erasure
            .set_legal_hold(Some(&org), &subject, Some("Litigation hold LH-1")),
        "set_legal_hold",
    )?;
    let keys = st(
        s.erasure.find_for_subject(Some(&org), &subject),
        "find_for_subject",
    )?;
    ensure(
        held == 2
            && keys.len() == 2
            && keys.iter().all(|k| {
                k.legal_hold && k.legal_hold_reason.as_deref() == Some("Litigation hold LH-1")
            }),
        || format!("legal hold on {held} keys: {keys:?}"),
    )?;
    let released = st(
        s.erasure.set_legal_hold(Some(&org), &subject, None),
        "set_legal_hold",
    )?;
    let keys = st(
        s.erasure.find_for_subject(Some(&org), &subject),
        "find_for_subject",
    )?;
    ensure(released == 2 && keys.iter().all(|k| !k.legal_hold), || {
        "legal hold not released".into()
    })?;
    let deferred = st(
        s.erasure.mark_erasure_deferred(Some(&org), &subject),
        "mark_erasure_deferred",
    )?;
    let keys = st(
        s.erasure.find_for_subject(Some(&org), &subject),
        "find_for_subject",
    )?;
    ensure(
        deferred == 2 && keys.iter().all(|k| k.erasure_deferred),
        || "erasure deferral not marked".into(),
    )
}

fn ds_07(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject, other) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let (l1, l2) = (cx.label("ds7a")?, cx.label("ds7b")?);
    for (subj, l) in [(&subject, &l1), (&subject, &l2), (&other, &l1)] {
        st(
            s.runtime.insert(&subject_key(cx, Some(&org), subj, l, 1)?),
            "insert",
        )?;
    }
    let one = st(s.erasure.delete(Some(&org), &subject, Some(&l1)), "delete")?;
    ensure(
        one == 1
            && st(s.runtime.find(Some(&org), &subject, &l1), "find")?.is_none()
            && st(s.runtime.find(Some(&org), &subject, &l2), "find")?.is_some(),
        || "deleting one label".into(),
    )?;
    let rest = st(s.erasure.delete(Some(&org), &subject, None), "delete")?;
    ensure(
        rest == 1
            && st(
                s.runtime.find_for_subject(Some(&org), &subject),
                "find_for_subject",
            )?
            .is_empty()
            && st(s.runtime.find(Some(&org), &other, &l1), "find")?.is_some(),
        || "deleting all of a subject's keys touched another subject".into(),
    )
}

fn ds_08(cx: &Ctx<'_>, s: SubjectRoles<'_>) -> Outcome {
    let (org, subject, other) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let (l1, l2) = (cx.label("ds8a")?, cx.label("ds8b")?);
    let tomb = |subj: &str, l: &str| {
        st(
            s.runtime.is_tombstoned(Some(&org), subj, l),
            "is_tombstoned",
        )
    };
    ensure(!tomb(&subject, &l1)?, || "tombstone before erasure".into())?;
    st(
        s.erasure.tombstone(Some(&org), &subject, &l1, &cx.uuid()?),
        "tombstone",
    )?;
    ensure(
        tomb(&subject, &l1)? && !tomb(&subject, &l2)? && !tomb(&other, &l1)?,
        || "tombstone scope".into(),
    )?;
    let first = st(s.erasure.reinstate(Some(&org), &subject, &l1), "reinstate")?;
    let second = st(s.erasure.reinstate(Some(&org), &subject, &l1), "reinstate")?;
    ensure(first == 1 && second == 0 && !tomb(&subject, &l1)?, || {
        format!("reinstate returned {first} then {second}")
    })
}

// ----------------------------------------------------------------------------- storage binding

struct Row {
    pk: String,
    subject: Option<String>,
    value: StoredValue,
}

fn put(
    cx: &Ctx<'_>,
    t: &StorageTarget<'_>,
    org: &str,
    subject: Option<&str>,
    label: &str,
    version: u32,
    bi: Option<&str>,
) -> Result<Row, String> {
    let pk = cx.uuid()?;
    cx.fixture()
        .prepare_row(t.table, std::slice::from_ref(&pk), Some(org), subject)?;
    let value = stored(cx, binding(Some(org), label, version), bi)?;
    st(
        t.binding
            .write(&field(t.table, t.column, &pk), &value, subject),
        "write",
    )?;
    Ok(Row {
        pk,
        subject: subject.map(str::to_owned),
        value,
    })
}

fn same(a: &StoredValue, b: &StoredValue) -> bool {
    a.binding == b.binding
        && a.ciphertext == b.ciphertext
        && a.signature == b.signature
        && a.blind_index == b.blind_index
}

fn read(t: &StorageTarget<'_>, pk: &str) -> Result<Option<StoredValue>, String> {
    st(t.binding.read(&field(t.table, t.column, pk)), "read")
}

fn sb_01(cx: &Ctx<'_>, t: &StorageTarget<'_>) -> Outcome {
    let (org, subject) = (cx.uuid()?, cx.uuid()?);
    let label = cx.label("sb1")?;
    let row = put(cx, t, &org, Some(&subject), &label, 1, Some(&cx.uuid()?))?;
    let back = read(t, &row.pk)?.ok_or("value not found")?;
    ensure(same(&back, &row.value), || format!("read back {back:?}"))?;
    let replacement = stored(cx, binding(Some(&org), &label, 1), Some(&cx.uuid()?))?;
    st(
        t.binding.write(
            &field(t.table, t.column, &row.pk),
            &replacement,
            row.subject.as_deref(),
        ),
        "write",
    )?;
    let back = read(t, &row.pk)?.ok_or("value not found")?;
    ensure(same(&back, &replacement), || {
        "second write did not replace the value".into()
    })
}

fn sb_02(cx: &Ctx<'_>, t: &StorageTarget<'_>) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("sb2")?;
    let row = put(cx, t, &org, None, &label, 1, None)?;
    let ctx = field(t.table, t.column, &row.pk);
    let (first, second) = (
        st(t.binding.delete(&ctx), "delete")?,
        st(t.binding.delete(&ctx), "delete")?,
    );
    ensure(
        first == 1 && second == 0 && read(t, &row.pk)?.is_none(),
        || format!("delete returned {first} then {second}"),
    )
}

fn sorted(mut v: Vec<RecordPk>) -> Vec<RecordPk> {
    v.sort();
    v
}

fn sb_03(cx: &Ctx<'_>, t: &StorageTarget<'_>) -> Outcome {
    let org = cx.uuid()?;
    let label = cx.label("sb3")?;
    let (bi_a, bi_b) = (cx.uuid()?, cx.uuid()?);
    let r1 = put(cx, t, &org, None, &label, 1, Some(&bi_a))?;
    let r2 = put(cx, t, &org, None, &label, 1, Some(&bi_b))?;
    let r3 = put(cx, t, &org, None, &label, 1, Some(&bi_a))?;
    let find = |v: &[String]| {
        st(
            t.binding.find_by_blind_index(t.table, t.column, v),
            "find_by_blind_index",
        )
    };
    let a = sorted(find(std::slice::from_ref(&bi_a))?);
    ensure(
        a == sorted(vec![vec![r1.pk.clone()], vec![r3.pk.clone()]]),
        || format!("lookup of one index: {a:?}"),
    )?;
    let both = sorted(find(&[bi_a.clone(), bi_b.clone()])?);
    ensure(
        both == sorted(vec![vec![r1.pk], vec![r2.pk], vec![r3.pk]]),
        || format!("lookup of two indexes: {both:?}"),
    )?;
    let many: Vec<String> = (0..65).map(|i| format!("bi-{i}")).collect();
    ensure(find(&[]).is_err() && find(&many).is_err(), || {
        "an empty or oversized lookup was accepted".into()
    })
}

fn sb_04(cx: &Ctx<'_>, t: &StorageTarget<'_>) -> Outcome {
    let (org, alice, bob) = (cx.uuid()?, cx.uuid()?, cx.uuid()?);
    let (l1, l2) = (cx.label("sb4a")?, cx.label("sb4b")?);
    let a1 = put(cx, t, &org, Some(&alice), &l1, 1, Some(&cx.uuid()?))?;
    let a2 = put(cx, t, &org, Some(&alice), &l2, 1, Some(&cx.uuid()?))?;
    let b1 = put(cx, t, &org, Some(&bob), &l1, 1, Some(&cx.uuid()?))?;
    let clear = |labels: Option<&[String]>| {
        st(
            t.binding
                .clear_blind_indexes_for_subject(Some(&org), &alice, labels),
            "clear_blind_indexes_for_subject",
        )
    };
    ensure(clear(Some(&[]))? == 0, || {
        "an empty label list cleared values".into()
    })?;
    let n = clear(Some(std::slice::from_ref(&l1)))?;
    let bi = |r: &Row| -> Result<Option<String>, String> {
        Ok(read(t, &r.pk)?.ok_or("value not found")?.blind_index)
    };
    ensure(
        n == 1
            && bi(&a1)?.is_none()
            && bi(&a2)? == a2.value.blind_index
            && bi(&b1)? == b1.value.blind_index,
        || format!("clearing one label cleared {n} values or the wrong ones"),
    )?;
    let cleared = read(t, &a1.pk)?.ok_or("value not found")?;
    ensure(
        cleared.ciphertext == a1.value.ciphertext && cleared.signature == a1.value.signature,
        || "the cleared value is no longer readable".into(),
    )?;
    let rest = clear(None)?;
    ensure(
        rest == 1 && bi(&a2)?.is_none() && bi(&b1)? == b1.value.blind_index,
        || format!("clearing all labels cleared {rest} values or another subject's"),
    )
}

fn rs_01(cx: &Ctx<'_>, t: &StorageTarget<'_>) -> Outcome {
    let (org, other_org) = (cx.uuid()?, cx.uuid()?);
    let (label, other_label) = (cx.label("rs1")?, cx.label("rs1x")?);
    let mut expected: Vec<String> = Vec::new();
    for _ in 0..5 {
        expected.push(put(cx, t, &org, None, &label, 1, None)?.pk);
    }
    put(cx, t, &org, None, &label, 2, None)?;
    put(cx, t, &other_org, None, &label, 1, None)?;
    put(cx, t, &org, None, &other_label, 1, None)?;
    expected.sort();
    let mut got: Vec<String> = Vec::new();
    let mut after: Option<RecordPk> = None;
    for _ in 0..10 {
        let rows = st(
            t.rotation.scan_for_rotation(
                t.table,
                t.column,
                Some(&org),
                &label,
                2,
                after.as_deref(),
                2,
            ),
            "scan_for_rotation",
        )?;
        ensure(rows.len() <= 2, || {
            format!("{} rows returned with limit 2", rows.len())
        })?;
        for r in &rows {
            ensure(
                r.value.binding.key_version < 2
                    && r.value.binding.key_label == label
                    && r.value.binding.org_id.as_deref() == Some(org.as_str()),
                || format!("row outside the scan: {:?}", r.value.binding),
            )?;
            got.extend(r.record_pk.iter().cloned());
        }
        match rows.last() {
            Some(last) => after = Some(last.record_pk.clone()),
            None => break,
        }
    }
    ensure(got == expected, || {
        format!("scanned {got:?}, expected {expected:?}")
    })
}
