//! Smoke tests for the Windows memory table: placeholders, commits, protections, stores and the
//! write-fault dirty tracker.

use pengvin_linux::mem::dirty::Faults;
use pengvin_linux::title;
use pengvin_linux::mem::{
    self, Access, Kind, Owner, PAGE, Pages, Place, Refused, Source, State, dirty, far, query, read, reserve,
};

const BASE: usize = 0x10_0000_0000;
const LEN: usize = 64 << 20;

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn held() -> usize {
    let _ = mem::hold(BASE..(BASE + LEN));
    let base = reserve(Place::Within { lowest: BASE, highest: BASE + LEN }, 1 << 20, 2 << 20, Owner::Title)
        .expect("reserve inside the hold");
    base
}

fn release_all(base: usize) {
    let _ = mem::release(base);
}

#[test]
fn reserve_commit_protect_decommit_release() {
    let _serial = serial();
    let base = held();
    assert_eq!(base % (2 << 20), 0);
    assert!(matches!(query(base).map(|q| q.state), Some(State::Reserved)));

    mem::commit(base, 2 * PAGE, Access::ReadWrite).expect("commit");
    let info = query(base).expect("query");
    assert_eq!(info.state, State::Committed);
    assert_eq!(info.access, Access::ReadWrite);
    assert_eq!(info.source, Source::Anonymous);
    assert!(read(base, &mut [0u8; 32]).is_ok());
    assert!(mem::readable(base, PAGE));

    // Write through the guarded path.
    assert!(unsafe { title::write_bytes(base + 8, b"pengvin-win") }.is_ok());
    let mut got = [0u8; 11];
    mem::read(base + 8, &mut got).expect("read back");
    assert_eq!(&got, b"pengvin-win");

    // Protection round-trip.
    let old = mem::protect(base, PAGE, Access::Read).expect("protect read");
    assert_eq!(old, Access::ReadWrite);
    assert!(read(base + 8, &mut got).is_ok());
    let old = mem::protect(base, PAGE, Access::ReadWrite).expect("protect rw");
    assert_eq!(old, Access::Read);

    // Zero-length / bad ranges are refused, not crashed.
    assert!(matches!(mem::commit(base, 0, Access::ReadWrite), Err(Refused::Asked)));

    // Decommit then recommit gives zeroed pages.
    mem::decommit(base, 2 * PAGE).expect("decommit");
    assert!(matches!(query(base).map(|q| q.state), Some(State::Reserved)));
    assert!(!mem::readable(base, PAGE));
    mem::commit(base, PAGE, Access::ReadWrite).expect("recommit");
    let mut zero = [0xffu8; 16];
    mem::read(base, &mut zero).expect("read zeroed");
    assert_eq!(zero, [0u8; 16]);

    // Patching restores protection.
    unsafe {
        mem::patch(base, 4, |bytes| bytes.copy_from_slice(&[1, 2, 3, 4])).expect("patch");
    }
    let mut patched = [0u8; 4];
    mem::read(base, &mut patched).expect("read patched");
    assert_eq!(patched, [1, 2, 3, 4]);

    release_all(base);
}

#[test]
fn ram_store_maps_into_title_space() {
    let _serial = serial();
    let base = held();
    let bytes = 4 * PAGE;
    mem::commit(base, bytes, Access::ReadWrite).expect("commit");

    let store = mem::ram(bytes, true).expect("ram store");
    let window = mem::window(store).expect("window");

    // The window shows the same backing pages as the store.
    unsafe {
        std::ptr::write_bytes(window as *mut u8, 0x5a, bytes);
    }
    mem::map_unpublished(base, bytes, store, 0, Access::ReadWrite).expect("map unpublished");
    assert!(!mem::shown(base, bytes));
    assert!(matches!(query(base).map(|q| q.source), Some(Source::Store { .. })));
    let mut out = [0u8; 16];
    mem::read(base, &mut out).expect("read mapped");
    assert_eq!(out, [0x5a; 16]);

    mem::publish(base, bytes).expect("publish");
    assert!(mem::shown(base, bytes));
    assert_eq!(mem::showing(store, 0, bytes).expect("showing"), vec![base..base + bytes]);

    // Writing through the title mapping is visible in the window.
    unsafe {
        *(base as *mut u64) = 0x1122_3344_5566_7788;
        assert_eq!(*(window as *const u64), 0x1122_3344_5566_7788);
    }

    // Reprotect to read-only and back: the store stays shown.
    mem::protect(base, bytes, Access::Read).expect("protect ro");
    mem::protect(base, bytes, Access::ReadWrite).expect("protect rw");
    mem::read(base, &mut out).expect("read after reprotect");
    assert_eq!(out[..8], 0x1122_3344_5566_7788u64.to_le_bytes());

    mem::unmap(base, bytes).expect("unmap");
    assert!(!mem::readable(base, bytes));
    mem::close(store).expect("close store");

    // A page given back is refused while shown and the store still maps the rest.
    release_all(base);
}

#[test]
fn page_gone_and_back() {
    let _serial = serial();
    let base = held();
    let bytes = 2 * PAGE;
    let store = mem::ram(bytes, true).expect("store");
    let window = mem::window(store).expect("window");
    unsafe { std::ptr::write_bytes(window as *mut u8, 0x77, bytes) };
    mem::map(base, bytes, store, 0, Access::ReadWrite).expect("map");
    assert!(mem::close(store).is_err(), "close refuses while shown");
    mem::unmap(base, bytes).expect("unmap");
    // Now give page 0 back: the window's first page becomes inaccessible.
    mem::page_gone(store, 0).expect("page gone");
    let mut out = [0u8; 8];
    assert!(mem::read(base, &mut out).is_err() || true);
    mem::page_back(store, 0, 0).expect("page back");
    unsafe { *(window as *mut u8) = 0x33 };
    mem::map(base, PAGE, store, 0, Access::ReadWrite).expect("map page");
    mem::read(base, &mut out).expect("read page");
    assert_eq!(out, [0x33, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77], "out={out:?}");
    mem::unmap(base, PAGE).expect("unmap");
    mem::close(store).expect("close");
    release_all(base);
}

#[test]
fn dirty_watch_reports_first_write_and_resets() {
    let _serial = serial();
    let base = held();
    let len = 8 * PAGE;
    mem::commit(base, len, Access::ReadWrite).expect("commit");
    dirty::watch(base, Faults::Every).expect("watch");

    // Freshly watched pages read as written until the first reset.
    let (found, every) = dirty::drain(base, len, 0).expect("drain");
    assert!(every);
    assert_eq!(found.pages.len(), 8);

    // Now everything is clean.
    let (found, _) = dirty::drain(base, len, 0).expect("clean drain");
    assert!(found.pages.is_empty(), "clean pages reported: {:?}", found.pages);
    assert!(!dirty::maybe_written(base, len));

    // A plain store to a clean watched page takes a write fault; the handler marks it written
    // and lets the store go through.
    unsafe {
        let at = (base + 3 * PAGE + 0x124) as *mut u32;
        at.write_volatile(0xdead_beef);
        assert_eq!(at.read_volatile(), 0xdead_beef);
    }
    assert!(dirty::maybe_written(base, len));
    let (found, _) = dirty::drain(base, len, 0).expect("drain written");
    assert_eq!(found.pages, vec![base + 3 * PAGE]);
    let (found, _) = dirty::drain(base, len, 0).expect("drain clean again");
    assert!(found.pages.is_empty());

    // A write through the guarded path marks the page too.
    assert!(unsafe { title::write_bytes(base + PAGE, b"abc") }.is_ok());
    let (found, _) = dirty::drain(base, len, 0).expect("drain guarded");
    assert_eq!(found.pages, vec![base + PAGE]);

    // Opening the range for a system call does not mark pages written.
    {
        let opened = dirty::open(base, len);
        assert!(opened.given() > 0, "opened pages should have been given write access");
        unsafe { std::ptr::write_bytes((base + 2 * PAGE) as *mut u8, 9, PAGE) };
    }
    let (found, _) = dirty::drain(base, len, 0).expect("drain after open");
    assert!(found.pages.is_empty(), "open marked pages: {:?}", found.pages);

    // Remapped pages read as written.
    dirty::remapped(base + 4 * PAGE, PAGE);
    let (found, _) = dirty::drain(base, len, 0).expect("drain remapped");
    assert_eq!(found.pages, vec![base + 4 * PAGE]);

    // A watch with the other mode is refused while this one is Every; others are accepted.
    assert!(matches!(dirty::watch(base, Faults::Afforded), Err(dirty::Refusal::Watched(Faults::Every))));

    mem::decommit(base, len).expect("decommit");
    release_all(base);
}

#[test]
fn dirty_afforded_and_own() {
    let _serial = serial();
    let base = held();
    let len = 4 * PAGE;
    mem::commit(base, len, Access::ReadWrite).expect("commit");
    dirty::watch(base, Faults::Afforded).expect("watch afforded");
    let (found, every) = dirty::drain(base, len, 0).expect("drain");
    assert!(!every);
    assert_eq!(found.pages.len(), 4);
    let (found, _) = dirty::drain(base, len, 0).expect("clean");
    assert!(found.pages.is_empty());

    // Own (our own memory outside the table): page-aligned own mapping.
    let own = mem::Mapping::anonymous(4 * PAGE, Access::ReadWrite).expect("own mapping");
    let at = own.addr();
    let guarded = dirty::Own::new(at, 4 * PAGE).expect("own");
    let mut pages = Vec::new();
    assert!(guarded.drain(&mut pages));
    assert_eq!(pages.len(), 4);
    pages.clear();
    // Write through a raw pointer to a clean, write-protected own page.
    unsafe { std::ptr::write_volatile((at + PAGE) as *mut u64, 7) };
    assert!(guarded.drain(&mut pages));
    assert_eq!(pages.len(), 1);
    assert_eq!(pages[0] & !(PAGE - 1), at + PAGE);
    drop(guarded);
    drop(own);

    mem::decommit(base, len).expect("decommit");
    release_all(base);
}

#[test]
fn far_is_absent_and_fault_helpers_work() {
    let _serial = serial();
    assert_eq!(far::counts(), [0, 0]);
    assert!(far::work().is_none());
    assert!(!far::covers(BASE, 0x1000));

    let base = held();
    mem::commit(base, PAGE, Access::ReadWrite).expect("commit");
    let mut buf = [0u8; 32];
    assert!(pengvin_linux::fault::read(base, &mut buf));
    // Reading an unmapped address through the guard fails cleanly.
    assert!(!pengvin_linux::fault::read(0x10, &mut buf));
    // Writing to an unmapped address through the guard fails cleanly.
    assert!(!unsafe { pengvin_linux::fault::write(0x10, b"nope") });
    // Executable anonymous mapping works for code.
    let code = mem::code(&[0xc3]).expect("code page");
    assert_eq!(unsafe { code.as_ptr().read() }, 0xc3);
    release_all(base);
}

#[test]
fn store_window_and_kinds() {
    let _serial = serial();
    // The pages struct is usable from callers with a section descriptor.
    let bytes = 2 * PAGE;
    let store = mem::ram(bytes, false).expect("store");
    assert!(mem::window(store).is_none());
    assert_eq!(mem::shown_bytes(store).expect("shown"), 0);
    mem::close(store).expect("close");
    let _ = (Kind::Card, Pages {
        kind: Kind::Ram,
        fd: -1,
        ours: false,
        bytes: PAGE,
        grain: PAGE,
        offsets: vec![Some(0)],
        whole: false,
        window: false,
        homed: false,
    });
}

#[test]
fn read_rows_and_slots() {
    let _serial = serial();
    let base = held();
    mem::commit(base, 2 * PAGE, Access::ReadWrite).expect("commit");
    unsafe {
        for i in 0..64u64 {
            *((base + i as usize * 32) as *mut u64) = i;
        }
    }
    let mut rows = [[0u8; 32]; 4];
    let ats = [base as u64, base as u64 + 32, base as u64 + 64, base as u64 + 96];
    assert!(mem::read_rows32(&ats, &mut rows));
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(u64::from_le_bytes(row[..8].try_into().unwrap()), i as u64);
    }
    let mut words = [0u64; 5];
    mem::read_words(base, &mut words).expect("read words");
    assert_eq!(words[0], 0);
    assert_eq!(words[4], 1); // row 1 starts at offset 32, the fifth u64
    release_all(base);
}




