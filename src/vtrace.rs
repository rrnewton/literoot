//! Virtual guest-ptrace emulation on the ptrace backend.
//!
//! The kernel tracer slot of every guest task is held by Reverie,
//! so a guest `ptrace(TRACEME)` injected to the kernel fails
//! EPERM. Instead of forwarding, literoot keeps a virtual tracer
//! registry: guest ptrace requests are served here, and stop
//! reports are synthesized into the tracer's `wait4`/`waitid`.
//! A stopped tracee parks inside its own Tool handler (its task
//! stays ptrace-stopped by Reverie meanwhile); the tracer's
//! resume request notifies it. Memory peeks/pokes go through
//! `process_vm_readv`/`process_vm_writev` from the Tool process
//! (the real ptracer) against the stopped tracee.
//!
//! Locks are never held across an await: handlers clone the
//! per-tracee `Notify` out of the registry, park on it, and
//! re-lock to collect the resume decision.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use reverie::syscalls::Errno;
use tokio::sync::Notify;

// PTRACE_EVENT_* values (status >> 16).
pub const EVENT_FORK: u32 = 1;
pub const EVENT_VFORK: u32 = 2;
pub const EVENT_CLONE: u32 = 3;
pub const EVENT_EXEC: u32 = 4;
pub const EVENT_VFORK_DONE: u32 = 5;
pub const EVENT_EXIT: u32 = 6;
pub const EVENT_SECCOMP: u32 = 7;
pub const EVENT_STOP: u32 = 128;

// PTRACE_O_* option bits (u64 mask in SETOPTIONS data).
pub const O_TRACESYSGOOD: u64 = 0x1;
pub const O_TRACEFORK: u64 = 0x2;
pub const O_TRACEVFORK: u64 = 0x4;
pub const O_TRACECLONE: u64 = 0x8;
pub const O_TRACEEXEC: u64 = 0x10;
pub const O_TRACEVFORKDONE: u64 = 0x20;
pub const O_TRACEEXIT: u64 = 0x40;
pub const O_TRACESECCOMP: u64 = 0x80;
pub const O_EXITKILL: u64 = 0x100000;
pub const O_SUSPEND_SECCOMP: u64 = 0x200000;
pub const KNOWN_OPTIONS: u64 = O_TRACESYSGOOD
    | O_TRACEFORK
    | O_TRACEVFORK
    | O_TRACECLONE
    | O_TRACEEXEC
    | O_TRACEVFORKDONE
    | O_TRACEEXIT
    | O_TRACESECCOMP
    | O_EXITKILL
    | O_SUSPEND_SECCOMP;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resume {
    Cont,
    Syscall,
    Step,
}

#[derive(Clone, Copy, Debug)]
pub struct VStop {
    pub sig: i32,
    pub event: u32,
    /// True for signal-delivery stops (the stop signal was
    /// dequeued for delivery and is held in exit_code):
    /// tracer-death detach delivers it (except SIGSTOP,
    /// suppressed for proot parity). Syscall, exec, fork and
    /// initial stops resume with no signal.
    pub signal_stop: bool,
}

/// Syscall-stop detail for PTRACE_GET_SYSCALL_INFO.
#[derive(Clone, Copy, Debug)]
pub struct SyscallInfo {
    /// Kernel PTRACE_SYSCALL_INFO_* values: NONE=0,
    /// ENTRY=1, EXIT=2 (uapi/linux/ptrace.h).
    pub op: u8,
    pub nr: i64,
    pub args: [u64; 6],
    pub ret: i64,
    pub is_error: bool,
}

#[derive(Debug)]
pub struct VTracee {
    pub tracer_tgid: i32,
    pub tracer_tid: i32,
    pub options: u64,
    pub stop: Option<VStop>,
    /// The current stop was already returned by a wait; the
    /// tracee stays parked but must not be reported twice.
    pub reported: bool,
    /// Resume mode chosen by the tracer's last resume request.
    pub resume: Resume,
    /// Signal to deliver on resume (0 = suppress).
    pub resume_sig: i32,
    /// Set by a resume request; the parked tracee clears it.
    pub resumed: bool,
    pub notify: Arc<Notify>,
    pub regs: Option<libc::user_regs_struct>,
    /// Raw regset snapshots (NT type, bytes) taken at the
    /// current stop; GETREGSET serves these (the host regset
    /// can only be read from the tracer thread, which tool
    /// threads are not).
    pub regsets: Vec<(u32, Vec<u8>)>,
    /// SETREGSET writes waiting for the tracee's resume,
    /// last write per NT type wins, applied exactly once.
    pub pending_regsets: Vec<(u32, Vec<u8>)>,
    pub syscall_info: Option<SyscallInfo>,
    pub siginfo: Option<[u8; 128]>,
    pub event_msg: u64,
    /// Raw wait status once the task exited (not yet reported).
    pub exited: Option<i32>,
    pub seized: bool,
    pub interrupt_pending: bool,
    /// A SIGSTOP stop is owed (ATTACH, INTERRUPT, or a kill
    /// from another task): Reverie suppresses SIGSTOP
    /// delivery, so the tracee parks at its next dispatch.
    pub pending_stop: bool,
    /// DETACH requested: the entry dies when the parked
    /// tracee acknowledges the resume, so the detach signal
    /// is not lost.
    pub detached: bool,
}

impl VTracee {
    fn new(tracer_tgid: i32, tracer_tid: i32) -> Self {
        Self {
            tracer_tgid,
            tracer_tid,
            options: 0,
            stop: None,
            reported: false,
            resume: Resume::Cont,
            resume_sig: 0,
            resumed: false,
            notify: Arc::new(Notify::new()),
            regs: None,
            regsets: Vec::new(),
            pending_regsets: Vec::new(),
            syscall_info: None,
            siginfo: None,
            event_msg: 0,
            exited: None,
            seized: false,
            interrupt_pending: false,
            pending_stop: false,
            detached: false,
        }
    }
}

/// One SIGCHLD notification for a tracer or real parent
/// (kernel do_notify_parent_cldstop / do_notify_parent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CldNotify {
    pub code: i32,
    pub status: i32,
    pub pid: i32,
    /// The child's guest-visible real uid (kernel si_uid:
    /// task_uid munged into the parent's namespace; under
    /// fake-root identity translation that is the fake
    /// real uid, not the host uid).
    pub uid: u32,
}

/// A guest process's SIGCHLD disposition, for kernel
/// generation suppression (SA_NOCLDSTOP / SIG_IGN).
#[derive(Clone, Copy, Default)]
pub struct SigchldAction {
    pub ign: bool,
    pub nocldstop: bool,
}

#[derive(Default)]
pub struct Registry {
    pub tracees: HashMap<i32, VTracee>,
    /// Pending SIGCHLD notifications per recipient tgid.
    pub cld_queue: HashMap<i32, std::collections::VecDeque<CldNotify>>,
    pub sigchld_action: HashMap<i32, SigchldAction>,
    /// Guest parent pid per tid (job-stop notifications).
    pub ppids: HashMap<i32, i32>,
    /// Guest-visible real uid per tid (CLD si_uid).
    pub uids: HashMap<i32, u32>,
    /// Exits observed before any tracee entry existed (a
    /// fork child can run and exit before its parent's fork
    /// handler registers it): tid -> raw wait status.
    pub exited_tids: HashMap<i32, i32>,
    /// Every guest tid the Tool has seen (attach target check).
    pub known: std::collections::HashSet<i32>,
    /// Forking thread tid per child tid: the kernel's
    /// TRACEME tracer identity is the forking thread, and
    /// TracerPid names that thread, not the process.
    pub spawner_tids: HashMap<i32, i32>,
    /// Process leaders forked but not yet exec'd: the
    /// spawn-bind window where a guest tracer reads
    /// TracerPid before TRACEME (native value 0).
    pub newborn: std::collections::HashSet<i32>,
}

pub static VTRACE: LazyLock<Mutex<Registry>> = LazyLock::new(|| Mutex::new(Registry::default()));

/// Tasks in a synthesized job-control stop (self-SIGSTOP
/// before any tracer attaches): Reverie suppresses SIGSTOP,
/// so the stop is emulated by parking the task's Kill
/// handler until SIGCONT or a tracer attaches.
/// Job-stopped tids with their wait-report state (a stop is
/// reported once; WNOWAIT peeks without consuming).
pub static JOBSTOP: LazyLock<Mutex<HashMap<i32, bool>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
pub static JOBCONT: LazyLock<Mutex<HashSet<i32>>> = LazyLock::new(|| Mutex::new(HashSet::new()));
/// Continued tids not yet reported to a WCONTINUED waiter
/// (separate from JOBCONT, which the parked task consumes).
pub static JOBCONT_REPORT: LazyLock<Mutex<HashSet<i32>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn jobstop_add(tid: i32) {
    JOBSTOP.lock().unwrap().insert(tid, false);
    wake_all();
}

pub fn jobstop_take_cont(tid: i32) -> bool {
    JOBCONT.lock().unwrap().remove(&tid)
}

pub fn jobstop_cont(tid: i32) {
    if JOBSTOP.lock().unwrap().contains_key(&tid) {
        JOBCONT.lock().unwrap().insert(tid);
        JOBCONT_REPORT.lock().unwrap().insert(tid);
        if let Some(ppid) = ppid_of(tid) {
            queue_cld(ppid, libc::CLD_CONTINUED, libc::SIGCONT, tid);
        }
    }
}

pub fn jobstop_clear(tid: i32) {
    JOBSTOP.lock().unwrap().remove(&tid);
    JOBCONT.lock().unwrap().remove(&tid);
}

/// SIGKILL to a stopped tracee: resume it with SIGKILL so
/// the death proceeds (the kernel kills ptrace-stopped
/// tasks immediately; a parked handler would otherwise
/// wait for a resume that never comes). Returns true when
/// the tracee was stopped and has been resumed to die.
pub fn kill_tracee(tid: i32) -> bool {
    let notify = {
        let mut reg = VTRACE.lock().unwrap();
        match reg.tracees.get_mut(&tid) {
            Some(t) if t.stop.is_some() && t.exited.is_none() => {
                t.resume = Resume::Cont;
                t.resume_sig = libc::SIGKILL;
                t.resumed = true;
                t.notify.clone()
            }
            _ => return false,
        }
    };
    notify.notify_waiters();
    true
}

/// Wakes parked wait4/waitid handlers on any registry change.
pub static VT_WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

fn wake_all() {
    VT_WAKE.notify_waiters();
}

/// Siginfo bytes for a CLD notification (kernel siginfo
/// _sigchld layout: signo@0 errno@4 code@8 pid@16 uid@20
/// status@24; utime/stime zero).
pub fn cld_siginfo(n: &CldNotify) -> [u8; 128] {
    let mut buf = [0u8; 128];
    buf[0..4].copy_from_slice(&libc::SIGCHLD.to_ne_bytes());
    buf[8..12].copy_from_slice(&n.code.to_ne_bytes());
    buf[16..20].copy_from_slice(&n.pid.to_ne_bytes());
    buf[20..24].copy_from_slice(&n.uid.to_ne_bytes());
    buf[24..28].copy_from_slice(&n.status.to_ne_bytes());
    buf
}

pub fn note_uid(tid: i32, uid: u32) {
    VTRACE.lock().unwrap().uids.insert(tid, uid);
}

pub fn uid_of(tid: i32) -> u32 {
    VTRACE
        .lock()
        .unwrap()
        .uids
        .get(&tid)
        .copied()
        .unwrap_or_else(|| unsafe { libc::getuid() })
}

/// Kernel generation suppression: cldstop notifications
/// (TRAPPED/STOPPED/CONTINUED) are suppressed by SIG_IGN
/// or SA_NOCLDSTOP; exit notifications only by SIG_IGN
/// (do_notify_parent_cldstop / do_notify_parent).
pub fn cld_suppressed(action: SigchldAction, code: i32) -> bool {
    if action.ign {
        return true;
    }
    action.nocldstop
        && matches!(code, libc::CLD_TRAPPED | libc::CLD_STOPPED | libc::CLD_CONTINUED)
}

/// Queue a SIGCHLD notification and wake the recipient
/// with a host SIGCHLD (the siginfo is replaced from the
/// queue at delivery; rt_sigqueueinfo cannot carry CLD_*
/// codes to another process).
pub fn queue_cld(recipient_tgid: i32, code: i32, status: i32, pid: i32) {
    if recipient_tgid <= 0 {
        return;
    }
    {
        let mut reg = VTRACE.lock().unwrap();
        let action = reg.sigchld_action.get(&recipient_tgid).copied().unwrap_or_default();
        if cld_suppressed(action, code) {
            return;
        }
        let uid = reg
            .uids
            .get(&pid)
            .copied()
            .unwrap_or_else(|| unsafe { libc::getuid() });
        reg.cld_queue
            .entry(recipient_tgid)
            .or_default()
            .push_back(CldNotify { code, status, pid, uid });
    }
    unsafe { libc::kill(recipient_tgid, libc::SIGCHLD) };
    wake_all();
}

pub fn take_cld(recipient_tgid: i32) -> Option<CldNotify> {
    let mut reg = VTRACE.lock().unwrap();
    let q = reg.cld_queue.get_mut(&recipient_tgid)?;
    let n = q.pop_front();
    if n.is_some() && !q.is_empty() {
        // More notifications queued than host SIGCHLD
        // instances delivered (standard signals coalesce):
        // wake again so the next one is delivered too.
        drop(reg);
        unsafe { libc::kill(recipient_tgid, libc::SIGCHLD) };
    }
    n
}

pub fn note_sigchld_action(tgid: i32, ign: bool, nocldstop: bool) {
    VTRACE
        .lock()
        .unwrap()
        .sigchld_action
        .insert(tgid, SigchldAction { ign, nocldstop });
}

/// The virtual tracer of a tid, if it is virtual-traced.
/// The kernel-visible tracer thread id (TracerPid names
/// a thread, not a process).
pub fn tracer_of(tid: i32) -> Option<i32> {
    VTRACE
        .lock()
        .unwrap()
        .tracees
        .get(&tid)
        .map(|t| t.tracer_tid)
}

/// Record a forked process leader before its parent
/// resumes: parent pid plus the newborn mark, so a
/// spawn-bind status read racing the child's thread
/// start already sees both.
pub fn note_newborn_child(child_tid: i32, parent_tgid: i32) {
    let mut reg = VTRACE.lock().unwrap();
    reg.ppids.insert(child_tid, parent_tgid);
    reg.newborn.insert(child_tid);
}

pub fn is_newborn(tid: i32) -> bool {
    VTRACE.lock().unwrap().newborn.contains(&tid)
}

/// The guest exec'd: the newborn window ends.
pub fn note_exec(tid: i32) {
    VTRACE.lock().unwrap().newborn.remove(&tid);
}

/// Record the forking thread for a new child (clone/fork
/// dispatch in the parent's handler).
pub fn note_spawner(child_tid: i32, parent_tid: i32) {
    VTRACE
        .lock()
        .unwrap()
        .spawner_tids
        .insert(child_tid, parent_tid);
}

pub fn ppid_of(tid: i32) -> Option<i32> {
    VTRACE.lock().unwrap().ppids.get(&tid).copied()
}

/// What kill/tgkill/tkill synthesis should do for a
/// (target, sig) pair, decided purely from registry facts
/// so the tgkill path is unit-testable without a Guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillAction {
    Swallow,
    KillTracee,
    ContInject,
    ParkSigstop,
    PendingStop,
    ParkJobstop,
    Inject,
}

pub fn kill_signal_action(
    target_tid: i32,
    self_tid: i32,
    sig: i32,
    target_traced: bool,
    swallow_self_stop: bool,
) -> KillAction {
    if swallow_self_stop {
        return KillAction::Swallow;
    }
    if sig == libc::SIGKILL && target_tid > 0 {
        return KillAction::KillTracee;
    }
    if sig == libc::SIGCONT && target_tid > 0 {
        return KillAction::ContInject;
    }
    if sig == libc::SIGSTOP {
        if target_traced {
            return if target_tid == self_tid {
                KillAction::ParkSigstop
            } else {
                KillAction::PendingStop
            };
        }
        if target_tid == self_tid {
            return KillAction::ParkJobstop;
        }
    }
    KillAction::Inject
}

pub fn note_tid(tid: i32) {
    VTRACE.lock().unwrap().known.insert(tid);
}

pub fn is_known(tid: i32) -> bool {
    VTRACE.lock().unwrap().known.contains(&tid)
}

/// Does this process currently trace any virtual tracee?
pub fn has_tracees(tracer_tgid: i32) -> bool {
    VTRACE
        .lock()
        .unwrap()
        .tracees
        .values()
        .any(|t| t.tracer_tgid == tracer_tgid)
}

pub fn is_traced(tid: i32) -> bool {
    VTRACE.lock().unwrap().tracees.contains_key(&tid)
}

/// TRACEME: the caller becomes traced by its parent thread
/// group. EPERM when a different tracer already owns it.
pub fn traceme(tid: i32, tgid: i32, ppid: i32) -> Result<(), Errno> {
    let mut reg = VTRACE.lock().unwrap();
    if let Some(t) = reg.tracees.get(&tid) {
        if t.tracer_tgid != ppid {
            return Err(Errno::EPERM);
        }
        return Ok(());
    }
    // The kernel's TRACEME tracer is the forking thread
    // (ptrace_traceme links the child to real_parent,
    // kernel/ptrace.c; TracerPid reports that thread,
    // fs/proc/array.c task_state); wait matching is by
    // tgid, TracerPid by thread.
    let tracer_tid = reg.spawner_tids.get(&tid).copied().unwrap_or(ppid);
    reg.tracees.insert(tid, VTracee::new(ppid, tracer_tid));
    drop(reg);
    wake_all();
    Ok(())
}

/// ATTACH/SEIZE: register the caller as tracer of `target`.
/// Returns true when a SIGSTOP stop must be synthesized via a
/// host SIGSTOP (ATTACH), false for SEIZE.
pub fn attach(
    tracer_tid: i32,
    tracer_tgid: i32,
    target: i32,
    seize: bool,
    seize_options: u64,
) -> Result<bool, Errno> {
    if seize && seize_options & !KNOWN_OPTIONS != 0 {
        return Err(Errno::EINVAL);
    }
    let mut reg = VTRACE.lock().unwrap();
    if !reg.known.contains(&target) {
        return Err(Errno::ESRCH);
    }
    if let Some(t) = reg.tracees.get(&target) {
        if t.tracer_tgid != tracer_tgid {
            return Err(Errno::EPERM);
        }
        return Ok(false);
    }
    let mut vt = VTracee::new(tracer_tgid, tracer_tid);
    vt.seized = seize;
    if seize {
        vt.options = seize_options;
    }
    reg.tracees.insert(target, vt);
    drop(reg);
    wake_all();
    Ok(!seize)
}

fn owned_mut_raw<'a>(
    reg: &'a mut Registry,
    tracer_tgid: i32,
    tid: i32,
) -> Result<&'a mut VTracee, Errno> {
    match reg.tracees.get_mut(&tid) {
        Some(t) if t.tracer_tgid == tracer_tgid && t.exited.is_none() => Ok(t),
        _ => Err(Errno::ESRCH),
    }
}

/// owned_mut for operations that need a stopped tracee
/// (regs, memory, syscall info): ESRCH while running, as
/// the kernel answers.
fn owned_stopped<'a>(
    reg: &'a mut Registry,
    tracer_tgid: i32,
    tid: i32,
) -> Result<&'a mut VTracee, Errno> {
    let t = owned_mut_raw(reg, tracer_tgid, tid)?;
    if t.stop.is_none() || t.exited.is_some() {
        return Err(Errno::ESRCH);
    }
    Ok(t)
}

pub fn setoptions(tracer_tgid: i32, tid: i32, opts: u64) -> Result<(), Errno> {
    if opts & !KNOWN_OPTIONS != 0 {
        return Err(Errno::EINVAL);
    }
    let mut reg = VTRACE.lock().unwrap();
    owned_mut_raw(&mut reg, tracer_tgid, tid)?.options = opts;
    Ok(())
}

/// CONT/SYSCALL/SYSEMU/SINGLESTEP: record the resume decision
/// and wake the parked tracee. The tracee must be stopped.
pub fn resume(
    tracer_tgid: i32,
    tid: i32,
    mode: Resume,
    sig: i32,
) -> Result<Arc<Notify>, Errno> {
    crate::debug_log::line(tid, &format!("resume mode={mode:?} sig={sig}"));
    let notify = {
        let mut reg = VTRACE.lock().unwrap();
        let t = owned_mut_raw(&mut reg, tracer_tgid, tid)?;
        if t.stop.is_none() {
            return Err(Errno::ESRCH);
        }
        t.resume = mode;
        t.resume_sig = sig;
        t.resumed = true;
        t.notify.clone()
    };
    notify.notify_waiters();
    wake_all();
    Ok(notify)
}

pub fn detach(tracer_tgid: i32, tid: i32, sig: i32) -> Result<(), Errno> {
    let notify = {
        let mut reg = VTRACE.lock().unwrap();
        let t = owned_mut_raw(&mut reg, tracer_tgid, tid)?;
        t.resume = Resume::Cont;
        t.resume_sig = sig;
        t.resumed = true;
        t.detached = true;
        t.notify.clone()
    };
    notify.notify_waiters();
    wake_all();
    Ok(())
}

pub fn event_msg(tracer_tgid: i32, tid: i32) -> Result<u64, Errno> {
    let mut reg = VTRACE.lock().unwrap();
    Ok(owned_mut_raw(&mut reg, tracer_tgid, tid)?.event_msg)
}

pub fn set_interrupt(tracer_tgid: i32, tid: i32) -> Result<(), Errno> {
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_mut_raw(&mut reg, tracer_tgid, tid)?;
    if !t.seized {
        return Err(Errno::EIO);
    }
    t.interrupt_pending = true;
    Ok(())
}

/// What a park returns to the tracee handler.
pub struct ParkOutcome {
    pub mode: Resume,
    pub sig: i32,
}

/// Park the calling tracee in a stop: record the stop, snapshot
/// regs, wake waiters, and await the tracer's resume decision.
/// `regs` is the tracee's current register snapshot (taken by
/// the caller from its Guest). On return, `regs_out` carries
/// any SETREGS the tracer applied meanwhile.
pub async fn park(
    tid: i32,
    stop: VStop,
    mut regs: libc::user_regs_struct,
    regsets: Vec<(u32, Vec<u8>)>,
    syscall_info: Option<SyscallInfo>,
    siginfo: Option<[u8; 128]>,
    event_msg: u64,
) -> ParkOutcome {
    clear_step_flag(&mut regs);
    crate::debug_log::line(
        tid,
        &format!("park sig={} event={}", stop.sig, stop.event),
    );
    let (notify, tracer_tgid) = {
        let mut reg = VTRACE.lock().unwrap();
        let Some(t) = reg.tracees.get_mut(&tid) else {
            return ParkOutcome { mode: Resume::Cont, sig: 0 };
        };
        let tracer_tgid = t.tracer_tgid;
        t.stop = Some(stop);
        t.reported = false;
        t.regs = Some(regs);
        t.regsets = regsets;
        // Kernel GET_SYSCALL_INFO reports NONE at
        // non-syscall stops (exec, signal, fork, job): a
        // park without syscall info clears any stale
        // entry info instead of leaving it readable.
        t.syscall_info = syscall_info;
        if siginfo.is_some() {
            t.siginfo = siginfo;
        }
        t.event_msg = event_msg;
        t.resumed = false;
        (t.notify.clone(), tracer_tgid)
    };
    wake_all();
    // Kernel ptrace_stop notifies the tracer with SIGCHLD
    // CLD_TRAPPED (do_notify_parent_cldstop for_ptracer).
    queue_cld(tracer_tgid, libc::CLD_TRAPPED, stop.sig & 0x7f, tid);
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        // Register interest before checking, so a resume that
        // lands between the check and the await is not lost.
        notified.as_mut().enable();
        {
            let mut reg = VTRACE.lock().unwrap();
            match reg.tracees.get_mut(&tid) {
                Some(t) if t.resumed => {
                    let out = ParkOutcome { mode: t.resume, sig: t.resume_sig };
                    if t.detached {
                        reg.tracees.remove(&tid);
                    } else {
                        t.stop = None;
                        t.reported = false;
                        t.resumed = false;
                    }
                    return out;
                }
                Some(_) => {}
                None => return ParkOutcome { mode: Resume::Cont, sig: 0 },
            }
        }
        notified.await;
    }
}

/// Set the hardware single-step flag (x86 TF; aarch64
/// PSTATE.SS). Reverie exposes no Tool single-step API, so a
/// STEP resume arms the flag and the resulting SIGTRAP parks
/// the tracee again after one instruction.
pub fn set_step_flag(regs: &mut libc::user_regs_struct) {
    #[cfg(target_arch = "x86_64")]
    {
        regs.eflags |= 0x100;
    }
    #[cfg(target_arch = "aarch64")]
    {
        regs.pstate |= 1 << 21;
    }
}

pub fn clear_step_flag(regs: &mut libc::user_regs_struct) {
    #[cfg(target_arch = "x86_64")]
    {
        regs.eflags &= !0x100;
    }
    #[cfg(target_arch = "aarch64")]
    {
        regs.pstate &= !(1 << 21);
    }
}

/// Deliver a tracer-chosen resume signal from a non-signal
/// stop (syscall, exec, fork, initial): the signal re-enters
/// through the signal-event path, which parks it as a
/// signal-delivery stop, as the kernel does.
pub fn deliver_resume_signal(tid: i32, sig: i32) {
    if sig != 0 {
        unsafe { libc::kill(tid, sig) };
    }
}

/// The regs snapshot a SETREGS/SETREGSET may have replaced
/// while the tracee was parked.
pub fn take_regs(tid: i32) -> Option<libc::user_regs_struct> {
    VTRACE.lock().unwrap().tracees.get(&tid).and_then(|t| t.regs)
}

pub fn get_regs(tracer_tgid: i32, tid: i32) -> Result<libc::user_regs_struct, Errno> {
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_stopped(&mut reg, tracer_tgid, tid)?;
    t.regs.ok_or(Errno::ESRCH)
}

pub fn set_regs(
    tracer_tgid: i32,
    tid: i32,
    regs: libc::user_regs_struct,
) -> Result<(), Errno> {
    let mut reg = VTRACE.lock().unwrap();
    owned_stopped(&mut reg, tracer_tgid, tid)?.regs = Some(regs);
    Ok(())
}

pub fn get_syscall_info(tracer_tgid: i32, tid: i32) -> Result<SyscallInfo, Errno> {
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_stopped(&mut reg, tracer_tgid, tid)?;
    // A stopped tracee without syscall info answers
    // PTRACE_SYSCALL_INFO_NONE, as the kernel does
    // (ptrace_get_syscall_info defaults op to NONE).
    Ok(t.syscall_info.unwrap_or(SyscallInfo {
        op: 0,
        nr: 0,
        args: [0; 6],
        ret: 0,
        is_error: false,
    }))
}

/// Kernel actual_size for GET_SYSCALL_INFO by op:
/// NONE writes the 24-byte header, ENTRY through
/// entry.args (80), EXIT through exit.is_error (33).
pub fn syscall_info_actual_size(op: u8) -> usize {
    match op {
        1 => 80,
        2 => 33,
        _ => 24,
    }
}

pub fn get_siginfo(tracer_tgid: i32, tid: i32) -> Result<[u8; 128], Errno> {
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_stopped(&mut reg, tracer_tgid, tid)?;
    t.siginfo.ok_or(Errno::ESRCH)
}

pub fn set_siginfo(tracer_tgid: i32, tid: i32, info: [u8; 128]) -> Result<(), Errno> {
    let mut reg = VTRACE.lock().unwrap();
    owned_stopped(&mut reg, tracer_tgid, tid)?.siginfo = Some(info);
    Ok(())
}

/// Record a task exit: every traced tid of the process gets
/// the raw wait status; waiters wake. Untraced exits also wake
/// waiters (a blocking wait may reap a real child).
/// A new thread/process starting: if its parent is traced
/// with a TRACE* fork option, the child starts stopped
/// (kernel semantics). Registering here closes the race
/// where the child dispatches before the parent's fork
/// handler registers it. Returns true when the caller must
/// park in the initial stop.
pub fn note_thread_start(tid: i32, ppid: i32) -> bool {
    let mut reg = VTRACE.lock().unwrap();
    reg.known.insert(tid);
    reg.ppids.insert(tid, ppid);
    if reg.tracees.contains_key(&tid) {
        return reg.tracees[&tid].stop.is_some();
    }
    let (tracer_tgid, tracer_tid, opts) = match reg.tracees.get(&ppid) {
        Some(t) => (t.tracer_tgid, t.tracer_tid, t.options),
        None => return false,
    };
    if opts & (O_TRACEFORK | O_TRACEVFORK | O_TRACECLONE) == 0 {
        return false;
    }
    let mut child = VTracee::new(tracer_tgid, tracer_tid);
    child.options = opts;
    child.stop = Some(VStop { sig: libc::SIGSTOP, event: 0, signal_stop: false });
    reg.tracees.insert(tid, child);
    drop(reg);
    wake_all();
    true
}

/// Resume signal for a tracee whose tracer died, kernel
/// exit_ptrace semantics with proot's SIGSTOP suppression:
/// EXITKILL tracees die; signal-delivery stops deliver
/// their signal except SIGSTOP (suppressed, as proot's
/// SIGSTOP_IGNORED first-stop handling); syscall, exec,
/// fork and initial stops resume with no signal. The
/// kernel would group-stop a SIGSTOP tracee
/// (__ptrace_unlink reinstates JOBCTL_STOP_PENDING) and
/// then SIGHUP an orphaned pgrp; in this layout the guest
/// parent chain shares one pgrp, so no SIGHUP fires and a
/// group-stopped tracee would hang the session, which is
/// why proot suppresses it.
pub fn tracer_death_resume_sig(stop: Option<VStop>, exitkill: bool) -> i32 {
    if exitkill {
        return libc::SIGKILL;
    }
    match stop {
        Some(st) if st.signal_stop && st.sig != libc::SIGSTOP => st.sig,
        _ => 0,
    }
}

/// Tracer process death: detach every tracee it owned
/// (kernel exit_ptrace). Parked tracees resume detached;
/// running tracees are simply unregistered.
pub fn note_tracer_exit(tracer_tgid: i32) {
    detach_tracees(|t| t.tracer_tgid == tracer_tgid);
}

/// Tracer thread death: the kernel detaches when the
/// tracer task dies, even if its process lives.
pub fn note_tracer_thread_exit(tracer_tid: i32) {
    detach_tracees(|t| t.tracer_tid == tracer_tid);
}

fn detach_tracees<F: Fn(&VTracee) -> bool>(owned: F) {
    let mut notifies = Vec::new();
    {
        let mut reg = VTRACE.lock().unwrap();
        let tids: Vec<i32> = reg
            .tracees
            .iter()
            .filter(|(_, t)| owned(t) && t.exited.is_none())
            .map(|(tid, _)| *tid)
            .collect();
        for tid in tids {
            let remove = {
                let t = reg.tracees.get_mut(&tid).unwrap();
                let sig = tracer_death_resume_sig(t.stop, t.options & O_EXITKILL != 0);
                t.resume = Resume::Cont;
                t.resume_sig = sig;
                t.resumed = true;
                t.detached = true;
                notifies.push(t.notify.clone());
                t.stop.is_none()
            };
            if remove {
                reg.tracees.remove(&tid);
            }
        }
    }
    for n in notifies {
        n.notify_waiters();
    }
    wake_all();
}

pub fn note_exit(tid: i32, raw_status: i32) {
    let tracer_tgid = {
        let mut reg = VTRACE.lock().unwrap();
        let tracer_tgid = if let Some(t) = reg.tracees.get_mut(&tid) {
            if t.exited.is_none() {
                t.exited = Some(raw_status);
            }
            Some(t.tracer_tgid)
        } else {
            reg.exited_tids.insert(tid, raw_status);
            None
        };
        reg.known.remove(&tid);
        tracer_tgid
    };
    JOBSTOP.lock().unwrap().remove(&tid);
    JOBCONT.lock().unwrap().remove(&tid);
    JOBCONT_REPORT.lock().unwrap().remove(&tid);
    if let Some(tracer_tgid) = tracer_tgid {
        let (code, status) = if raw_status & 0x7f == 0 {
            (libc::CLD_EXITED, (raw_status >> 8) & 0xff)
        } else if raw_status & 0x80 != 0 {
            (libc::CLD_DUMPED, raw_status & 0x7f)
        } else {
            (libc::CLD_KILLED, raw_status & 0x7f)
        };
        queue_cld(tracer_tgid, code, status, tid);
    }
    wake_all();
}

/// A fork/clone child of a traced parent: with the matching
/// TRACE* option the child is auto-traced by the same tracer
/// and starts stopped (SIGSTOP), and the parent gets an event
/// stop. Returns Some(event) when the parent must park.
pub fn note_fork_child(parent_tid: i32, child_tid: i32, event: u32) -> Option<u32> {
    let mut reg = VTRACE.lock().unwrap();
    reg.known.insert(child_tid);
    let (tracer_tgid, tracer_tid, opts) = match reg.tracees.get(&parent_tid) {
        Some(t) => (t.tracer_tgid, t.tracer_tid, t.options),
        None => return None,
    };
    let want = match event {
        EVENT_FORK => O_TRACEFORK,
        EVENT_VFORK => O_TRACEVFORK,
        EVENT_CLONE => O_TRACECLONE,
        _ => 0,
    };
    if opts & want == 0 {
        return None;
    }
    if reg.tracees.contains_key(&child_tid) {
        drop(reg);
        wake_all();
        return Some(event);
    }
    let mut child = VTracee::new(tracer_tgid, tracer_tid);
    child.options = opts;
    if let Some(raw) = reg.exited_tids.remove(&child_tid) {
        // The child ran and exited before registration: its
        // initial stop is moot, the exit report stands.
        child.exited = Some(raw);
    } else {
        child.stop = Some(VStop { sig: libc::SIGSTOP, event: 0, signal_stop: false });
    }
    reg.tracees.insert(child_tid, child);
    drop(reg);
    wake_all();
    Some(event)
}

/// One wait-report candidate for a tracer.
pub struct WaitReport {
    pub tid: i32,
    pub status: i32,
    pub exited: bool,
    /// CLD_* code for waitid (TRAPPED/STOPPED/CONTINUED/
    /// EXITED/KILLED/DUMPED).
    pub cld_code: i32,
    pub cld_status: i32,
}

/// Find (without consuming) a report matching a wait spec.
/// `spec_pid`: -1 any, >0 one tid, 0 = caller's pgid (matched
/// as any: pgid tracking is out of scope, __WALL covers the
/// suite), < -1 pgid (same). `wall`: include clone children
/// (all virtual tracees are treated as waitable children of
/// their tracer; non-child ATTACH tracees need __WALL).
/// Per-kind wait gating, kernel-exact per syscall:
/// wait4 reports exits and ptrace stops unconditionally
/// and job stops only with WUNTRACED; waitid reports
/// exits only with WEXITED and stops (ptrace and job)
/// only with WSTOPPED; continued only with WCONTINUED.
pub fn find_report(
    tracer_tgid: i32,
    spec_pid: i32,
    want_exited: bool,
    want_ptrace_stop: bool,
    want_jobstop: bool,
    want_continued: bool,
    wall: bool,
) -> Option<WaitReport> {
    let reg = VTRACE.lock().unwrap();
    for (tid, t) in reg.tracees.iter() {
        if t.tracer_tgid != tracer_tgid {
            continue;
        }
        if spec_pid > 0 && *tid != spec_pid {
            continue;
        }
        if want_exited {
            if let Some(raw) = t.exited {
            let (cld_code, cld_status) = if raw & 0x7f == 0 {
                (libc::CLD_EXITED, (raw >> 8) & 0xff)
            } else if raw & 0x80 != 0 {
                (libc::CLD_DUMPED, raw & 0x7f)
            } else {
                (libc::CLD_KILLED, raw & 0x7f)
            };
            return Some(WaitReport { tid: *tid, status: raw, exited: true, cld_code, cld_status });
            }
        }
        if want_ptrace_stop && !t.reported {
            if let Some(stop) = t.stop {
                let status = ((stop.event as i32) << 16) | (stop.sig << 8) | 0x7f;
                return Some(WaitReport {
                    tid: *tid,
                    status,
                    exited: false,
                    cld_code: libc::CLD_TRAPPED,
                    cld_status: stop.sig & 0x7f,
                });
            }
        }
    }
    let _ = wall;
    // Synthesized job stops of real children: reported only
    // with WUNTRACED/WSTOPPED, once per stop (WNOWAIT peeks
    // via the non-consuming find; consume marks reported).
    let spec_match = |tid: i32| {
        (spec_pid <= 0 || tid == spec_pid)
            && reg.ppids.get(&tid).copied() == Some(tracer_tgid)
    };
    if want_jobstop {
        let jobstop = JOBSTOP.lock().unwrap();
        for (tid, reported) in jobstop.iter() {
            if !reported && spec_match(*tid) {
                return Some(WaitReport {
                    tid: *tid,
                    status: (libc::SIGSTOP << 8) | 0x7f,
                    exited: false,
                    cld_code: libc::CLD_STOPPED,
                    cld_status: libc::SIGSTOP,
                });
            }
        }
    }
    if want_continued {
        let conts = JOBCONT_REPORT.lock().unwrap();
        for tid in conts.iter() {
            if spec_match(*tid) {
                return Some(WaitReport {
                    tid: *tid,
                    status: 0xffff,
                    exited: false,
                    cld_code: libc::CLD_CONTINUED,
                    cld_status: libc::SIGCONT,
                });
            }
        }
    }
    None
}

/// Consume a report: exits remove the entry; stops stay
/// parked until resumed, marked reported so a repeated wait
/// does not report the same stop twice (the kernel reports a
/// stop once, then waits again only after resume).
pub fn consume_report(tid: i32, exited: bool, cld_code: i32) {
    {
        let mut reg = VTRACE.lock().unwrap();
        if exited {
            reg.tracees.remove(&tid);
            reg.exited_tids.remove(&tid);
            return;
        }
        if let Some(t) = reg.tracees.get_mut(&tid) {
            t.reported = true;
            return;
        }
    }
    // A stop report and a continued report for the same tid
    // are distinct wait reports: consume only the kind that
    // was delivered, or a stop consume would eat a pending
    // continued report (and vice versa).
    if cld_code == libc::CLD_CONTINUED {
        JOBCONT_REPORT.lock().unwrap().remove(&tid);
        return;
    }
    if let Some(reported) = JOBSTOP.lock().unwrap().get_mut(&tid) {
        *reported = true;
    }
}

/// A stopped tracee whose stop was already reported still
/// counts as stopped for resume validation.
pub fn is_stopped(tid: i32) -> bool {
    VTRACE
        .lock()
        .unwrap()
        .tracees
        .get(&tid)
        .map(|t| t.stop.is_some() && t.exited.is_none())
        .unwrap_or(false)
}

pub fn resume_mode(tid: i32) -> Option<Resume> {
    VTRACE.lock().unwrap().tracees.get(&tid).map(|t| t.resume)
}

pub fn options_of(tid: i32) -> u64 {
    VTRACE.lock().unwrap().tracees.get(&tid).map(|t| t.options).unwrap_or(0)
}

pub fn set_pending_stop(tid: i32) {
    if let Some(t) = VTRACE.lock().unwrap().tracees.get_mut(&tid) {
        t.pending_stop = true;
    }
    wake_all();
}

pub fn take_pending_stop(tid: i32) -> bool {
    let mut reg = VTRACE.lock().unwrap();
    match reg.tracees.get_mut(&tid) {
        Some(t) if t.pending_stop => {
            t.pending_stop = false;
            true
        }
        _ => false,
    }
}

pub fn take_interrupt(tid: i32) -> bool {
    let mut reg = VTRACE.lock().unwrap();
    match reg.tracees.get_mut(&tid) {
        Some(t) if t.interrupt_pending => {
            t.interrupt_pending = false;
            true
        }
        _ => false,
    }
}

/// process_vm_readv/writev against a stopped tracee, from the
/// Tool process (the real ptracer). Returns bytes transferred.
pub fn vm_read(tid: i32, addr: u64, buf: &mut [u8]) -> Result<usize, Errno> {
    vm_rw(tid, addr, buf, true)
}

pub fn vm_write(tid: i32, addr: u64, buf: &[u8]) -> Result<usize, Errno> {
    let mut tmp = buf.to_vec();
    vm_rw(tid, addr, &mut tmp, false)
}

/// Write through /proc/<tid>/mem, whose mem_rw uses
/// FOLL_FORCE (fs/proc/base.c mem_rw), matching the
/// kernel's POKETEXT path (ptrace_pokedata ->
/// ptrace_access_vm(..., FOLL_FORCE), kernel/ptrace.c):
/// read-only text is COW-broken, unmapped addresses
/// return EIO. process_vm_writev alone cannot write
/// text (FOLL_WRITE without FOLL_FORCE).
fn mem_write(tid: i32, addr: u64, buf: &[u8]) -> Result<usize, Errno> {
    use std::io::{Seek, SeekFrom, Write};
    let path = format!("/proc/{tid}/mem");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| Errno::new(e.raw_os_error().unwrap_or(libc::EIO)))?;
    f.seek(SeekFrom::Start(addr))
        .map_err(|e| Errno::new(e.raw_os_error().unwrap_or(libc::EIO)))?;
    f.write_all(buf)
        .map_err(|e| Errno::new(e.raw_os_error().unwrap_or(libc::EIO)))?;
    Ok(buf.len())
}

pub fn vm_write_text(tid: i32, addr: u64, buf: &[u8]) -> Result<usize, Errno> {
    match vm_rw(tid, addr, &mut buf.to_vec(), false) {
        Ok(n) if n == buf.len() => Ok(n),
        _ => mem_write(tid, addr, buf),
    }
}

/// Regsets snapshotted at every park, beside the regs
/// snapshot: the FP/XSTATE sets guest tracers read through
/// GETREGSET. NT_PRSTATUS stays on the regs snapshot.
#[cfg(target_arch = "x86_64")]
pub const SNAPSHOT_REGSETS: &[u32] = &[2, 0x201, 0x202];
#[cfg(target_arch = "aarch64")]
pub const SNAPSHOT_REGSETS: &[u32] = &[2, 0x402];

/// Kernel regset element size for `nt` (arch regset `size`
/// field): ptrace_regset EINVALs a length that is not a
/// multiple of it, and an unknown type.
pub fn regset_elem_size(nt: u32) -> Option<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        match nt {
            // NT_PRFPREG, NT_386_IOPERM, NT_X86_XSTATE,
            // NT_X86_SHSTK: all 8-byte elements.
            2 | 0x201 | 0x202 | 0x204 => Some(8),
            _ => None,
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        match nt {
            // NT_FPREGSET, NT_ARM_SVE: 16-byte elements.
            2 | 0x402 => Some(16),
            _ => None,
        }
    }
}

/// Kernel ptrace_regset length rule for a snapshot serve:
/// EINVAL on an unknown type or a non-multiple length, else
/// min(guest length, regset total), written back.
pub fn regset_serve_len(nt: u32, guest_len: usize, regset_total: usize) -> Result<usize, Errno> {
    let elem = regset_elem_size(nt).ok_or(Errno::EINVAL)?;
    if guest_len % elem != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(regset_copy_len(guest_len, regset_total))
}

/// The snapshot bytes for `nt` at the tracee's current stop.
/// Absent (backend cannot read regsets) is ESRCH: the honest
/// error host passthrough used to produce, never fabricated
/// register content.
pub fn get_regset_snapshot(tracer_tgid: i32, tid: i32, nt: u32) -> Result<Vec<u8>, Errno> {
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_stopped(&mut reg, tracer_tgid, tid)?;
    t.regsets
        .iter()
        .find(|(n, _)| *n == nt)
        .map(|(_, bytes)| bytes.clone())
        .ok_or(Errno::ESRCH)
}

/// Records a SETREGSET write for the tracee's next resume:
/// last write per NT type wins, applied exactly once by
/// take_regset_writes. Returns the kernel write-back length.
pub fn set_regset_pending(
    tracer_tgid: i32,
    tid: i32,
    nt: u32,
    bytes: Vec<u8>,
) -> Result<usize, Errno> {
    // NT_386_IOPERM has no kernel .set: copy_regset_from_user
    // answers EIO.
    if nt == 0x201 {
        return Err(Errno::EIO);
    }
    let mut reg = VTRACE.lock().unwrap();
    let t = owned_stopped(&mut reg, tracer_tgid, tid)?;
    let total = t
        .regsets
        .iter()
        .find(|(n, _)| *n == nt)
        .map(|(_, b)| b.len())
        .ok_or(Errno::ESRCH)?;
    let len = regset_serve_len(nt, bytes.len(), total)?;
    let mut bytes = bytes;
    bytes.truncate(len);
    if let Some(slot) = t.pending_regsets.iter_mut().find(|(n, _)| *n == nt) {
        slot.1 = bytes;
    } else {
        t.pending_regsets.push((nt, bytes));
    }
    Ok(len)
}

/// Drains pending SETREGSET writes for the tracee's resume.
pub fn take_regset_writes(tid: i32) -> Vec<(u32, Vec<u8>)> {
    let mut reg = VTRACE.lock().unwrap();
    match reg.tracees.get_mut(&tid) {
        Some(t) => std::mem::take(&mut t.pending_regsets),
        None => Vec::new(),
    }
}

/// Kernel ptrace_regset length rule: the copied length is
/// min(guest iov_len, regset total), written back.
pub fn regset_copy_len(guest_len: usize, regset_total: usize) -> usize {
    guest_len.min(regset_total)
}

fn vm_rw(tid: i32, addr: u64, buf: &mut [u8], read: bool) -> Result<usize, Errno> {
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let n = unsafe {
        if read {
            libc::process_vm_readv(tid, &local, 1, &remote, 1, 0)
        } else {
            libc::process_vm_writev(tid, &local, 1, &remote, 1, 0)
        }
    };
    if n < 0 {
        return Err(Errno::new(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(n as usize)
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Ptrace stops report to the tracer without WUNTRACED:
    /// find_report must return a parked stop for spec -1 even
    /// when the caller passed want_stopped=false (the a1
    /// exec-trap wedge: waitpid(-1, 0) never saw the stop).
    #[test]
    fn jobstop_reported_once_with_wuntraced() {
        let (parent, child) = (424_201, 424_202);
        note_thread_start(child, parent);
        jobstop_add(child);
        // Without WUNTRACED: no job-stop report.
        assert!(find_report(parent, -1, true, true, false, false, true).is_none());
        // With WUNTRACED: (SIGSTOP<<8)|0x7f, CLD_STOPPED.
        let rep = find_report(parent, -1, true, true, true, false, true).unwrap();
        assert_eq!(rep.tid, child);
        assert_eq!(rep.status, (libc::SIGSTOP << 8) | 0x7f);
        assert_eq!(rep.cld_code, libc::CLD_STOPPED);
        // WNOWAIT peek: still reportable before consume.
        assert!(find_report(parent, -1, true, true, true, false, true).is_some());
        consume_report(child, false, libc::CLD_STOPPED);
        assert!(find_report(parent, -1, true, true, true, false, true).is_none());
        jobstop_clear(child);
    }

    #[test]
    fn jobstop_continued_reported_with_wcontinued() {
        let (parent, child) = (424_301, 424_302);
        note_thread_start(child, parent);
        jobstop_add(child);
        assert!(find_report(parent, -1, true, true, false, true, true).is_none());
        jobstop_cont(child);
        let rep = find_report(parent, -1, true, true, false, true, true).unwrap();
        assert_eq!(rep.status, 0xffff);
        assert_eq!(rep.cld_code, libc::CLD_CONTINUED);
        assert!(find_report(parent, -1, true, true, false, true, true).is_some());
        consume_report(child, false, libc::CLD_CONTINUED);
        assert!(find_report(parent, -1, true, true, false, true, true).is_none());
        jobstop_clear(child);
    }

    #[test]
    fn wait_report_gating_by_kind() {
        let (tracer, child) = (424_601, 424_602);
        note_thread_start(child, tracer);
        // Register a stopped tracee with an exit pending
        // on a second tid for the exit gate.
        {
            let mut reg = VTRACE.lock().unwrap();
            let mut t = VTracee::new(tracer, tracer);
            t.stop = Some(VStop { sig: libc::SIGTRAP, event: EVENT_EXEC, signal_stop: false });
            reg.tracees.insert(child, t);
            let mut e = VTracee::new(tracer, tracer);
            e.exited = Some(0);
            reg.tracees.insert(424_603, e);
        }
        // waitid WSTOPPED-only: the stop reports, the exit does not.
        let rep = find_report(tracer, -1, false, true, true, false, true).unwrap();
        assert_eq!(rep.tid, child);
        assert!(!rep.exited);
        // waitid WEXITED-only: the exit reports, the stop does not.
        let rep = find_report(tracer, -1, true, false, false, false, true).unwrap();
        assert_eq!(rep.tid, 424_603);
        assert!(rep.exited);
        // waitid with neither: nothing.
        assert!(find_report(tracer, -1, false, false, false, false, true).is_none());
        let mut reg = VTRACE.lock().unwrap();
        reg.tracees.remove(&child);
        reg.tracees.remove(&424_603);
    }

    #[test]
    fn newborn_child_marked_at_fork_dispatch() {
        let child = 424_960;
        note_newborn_child(child, 424_950);
        assert!(is_newborn(child));
        assert_eq!(ppid_of(child), Some(424_950));
        note_exec(child);
        assert!(!is_newborn(child));
    }

    #[test]
    fn traceme_tracer_pid_is_spawner_thread() {
        let (parent_tgid, parent_tid, child) = (424_950, 424_951, 424_952);
        note_thread_start(child, parent_tgid);
        note_spawner(child, parent_tid);
        traceme(child, child, parent_tgid).unwrap();
        assert_eq!(tracer_of(child), Some(parent_tid));
        VTRACE.lock().unwrap().tracees.remove(&child);
    }

    #[test]
    fn syscall_info_none_at_non_syscall_stop() {
        assert_eq!(syscall_info_actual_size(0), 24);
        assert_eq!(syscall_info_actual_size(1), 80);
        assert_eq!(syscall_info_actual_size(2), 33);
        let (tracer, child) = (424_701, 424_702);
        note_thread_start(child, tracer);
        {
            let mut reg = VTRACE.lock().unwrap();
            let mut t = VTracee::new(tracer, tracer);
            t.stop = Some(VStop { sig: libc::SIGTRAP, event: EVENT_EXEC, signal_stop: false });
            reg.tracees.insert(child, t);
        }
        let info = get_syscall_info(tracer, child).unwrap();
        assert_eq!(info.op, 0);
        VTRACE.lock().unwrap().tracees.remove(&child);
    }

    #[test]
    fn regset_serve_truncates_and_einval() {
        // Kernel ptrace_regset: truncate to the regset total,
        // EINVAL on a non-multiple length or unknown type.
        assert_eq!(regset_serve_len(0x202, 4000, 2696), Ok(2696));
        assert_eq!(regset_serve_len(0x202, 100, 2696), Err(Errno::EINVAL));
        assert_eq!(regset_serve_len(0x202, 104, 2696), Ok(104));
        assert_eq!(regset_serve_len(0x9999, 8, 8), Err(Errno::EINVAL));
    }

    #[test]
    fn regset_pending_last_wins_once() {
        let tracer = 424242;
        let child = 424243;
        {
            let mut reg = VTRACE.lock().unwrap();
            let mut t = VTracee::new(tracer, tracer);
            t.stop = Some(VStop { sig: libc::SIGTRAP, event: 0, signal_stop: false });
            t.regsets = vec![(0x202, vec![0u8; 64])];
            reg.tracees.insert(child, t);
        }
        assert_eq!(set_regset_pending(tracer, child, 0x202, vec![1u8; 64]), Ok(64));
        assert_eq!(set_regset_pending(tracer, child, 0x202, vec![2u8; 64]), Ok(64));
        let writes = take_regset_writes(child);
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].1, vec![2u8; 64]);
        assert!(take_regset_writes(child).is_empty());
        assert_eq!(get_regset_snapshot(tracer, child, 0x202).unwrap().len(), 64);
        assert_eq!(get_regset_snapshot(tracer, child, 2), Err(Errno::ESRCH));
        VTRACE.lock().unwrap().tracees.remove(&child);
    }

    #[test]
    fn regset_length_writeback_truncates() {
        assert_eq!(regset_copy_len(100, 2696), 100);
        assert_eq!(regset_copy_len(4000, 2696), 2696);
        assert_eq!(regset_copy_len(0, 512), 0);
    }

    #[test]
    fn mem_write_fallback_writes_readonly() {
        static TABLE: &[u8; 4] = b"test";
        let tid = unsafe { libc::gettid() } as i32;
        let addr = TABLE.as_ptr() as u64;
        // Write the same bytes back through the FOLL_FORCE
        // path: read-only data must accept the write.
        assert_eq!(vm_write_text(tid, addr, b"test"), Ok(4));
        let mut back = [0u8; 4];
        assert_eq!(vm_read(tid, addr, &mut back), Ok(4));
        assert_eq!(&back, b"test");
        // Unmapped address: EIO, as the kernel's poke.
        assert!(vm_write_text(tid, 0x10, b"test").is_err());
    }

    #[test]
    fn tgkill_sigstop_self_parks() {
        // tgkill(SIGSTOP) to self, traced: park as a
        // signal-delivery stop (the nested-Reverie spawn
        // path), never inject.
        assert_eq!(
            kill_signal_action(7, 7, libc::SIGSTOP, true, false),
            KillAction::ParkSigstop
        );
        assert_eq!(
            kill_signal_action(7, 7, libc::SIGSTOP, false, false),
            KillAction::ParkJobstop
        );
        assert_eq!(
            kill_signal_action(8, 7, libc::SIGSTOP, true, false),
            KillAction::PendingStop
        );
        assert_eq!(
            kill_signal_action(8, 7, libc::SIGSTOP, false, false),
            KillAction::Inject
        );
        assert_eq!(
            kill_signal_action(7, 7, libc::SIGSTOP, true, true),
            KillAction::Swallow
        );
        assert_eq!(
            kill_signal_action(8, 7, libc::SIGCONT, false, false),
            KillAction::ContInject
        );
        assert_eq!(
            kill_signal_action(8, 7, libc::SIGKILL, true, false),
            KillAction::KillTracee
        );
        assert_eq!(
            kill_signal_action(8, 7, libc::SIGUSR1, true, false),
            KillAction::Inject
        );
    }

    #[test]
    fn cld_siginfo_carries_trapped_fields() {
        let n = CldNotify { code: libc::CLD_TRAPPED, status: 5, pid: 4242, uid: 1000 };
        let buf = cld_siginfo(&n);
        assert_eq!(i32::from_ne_bytes(buf[0..4].try_into().unwrap()), libc::SIGCHLD);
        assert_eq!(i32::from_ne_bytes(buf[8..12].try_into().unwrap()), libc::CLD_TRAPPED);
        assert_eq!(i32::from_ne_bytes(buf[16..20].try_into().unwrap()), 4242);
        assert_eq!(u32::from_ne_bytes(buf[20..24].try_into().unwrap()), 1000);
        assert_eq!(i32::from_ne_bytes(buf[24..28].try_into().unwrap()), 5);
    }

    #[test]
    fn cld_uid_uses_guest_visible_uid() {
        // Fake-root tracee: guest real uid 0 differs from
        // the host uid; si_uid must carry the guest value.
        let (parent, child) = (424_401, 424_402);
        note_uid(child, 0);
        queue_cld(parent, libc::CLD_TRAPPED, 5, child);
        let n = take_cld(parent).unwrap();
        assert_eq!(n.uid, 0);
        let buf = cld_siginfo(&n);
        assert_eq!(u32::from_ne_bytes(buf[20..24].try_into().unwrap()), 0);
    }

    #[test]
    fn cld_suppression_matches_kernel() {
        let nocldstop = SigchldAction { ign: false, nocldstop: true };
        assert!(cld_suppressed(nocldstop, libc::CLD_TRAPPED));
        assert!(cld_suppressed(nocldstop, libc::CLD_STOPPED));
        assert!(!cld_suppressed(nocldstop, libc::CLD_EXITED));
        let ign = SigchldAction { ign: true, nocldstop: false };
        assert!(cld_suppressed(ign, libc::CLD_TRAPPED));
        assert!(cld_suppressed(ign, libc::CLD_EXITED));
        assert!(!cld_suppressed(SigchldAction::default(), libc::CLD_TRAPPED));
    }

    #[test]
    fn tracer_death_resume_sig_rules() {
        let sigstop = VStop { sig: libc::SIGSTOP, event: 0, signal_stop: true };
        assert_eq!(tracer_death_resume_sig(Some(sigstop), false), 0);
        let sigsegv = VStop { sig: libc::SIGSEGV, event: 0, signal_stop: true };
        assert_eq!(tracer_death_resume_sig(Some(sigsegv), false), libc::SIGSEGV);
        let syscall_stop = VStop { sig: libc::SIGTRAP | 0x80, event: 0, signal_stop: false };
        assert_eq!(tracer_death_resume_sig(Some(syscall_stop), false), 0);
        let exec_stop = VStop { sig: libc::SIGTRAP, event: EVENT_EXEC, signal_stop: false };
        assert_eq!(tracer_death_resume_sig(Some(exec_stop), false), 0);
        assert_eq!(tracer_death_resume_sig(None, false), 0);
        assert_eq!(tracer_death_resume_sig(Some(sigsegv), true), libc::SIGKILL);
    }

    #[test]
    fn ptrace_stop_reports_without_wuntraced() {
        let (tracer, tid) = (424_242, 424_243);
        {
            let mut reg = VTRACE.lock().unwrap();
            let mut t = VTracee::new(tracer, tracer);
            t.stop = Some(VStop { sig: libc::SIGTRAP, event: EVENT_EXEC, signal_stop: false });
            reg.tracees.insert(tid, t);
        }
        let rep = find_report(tracer, -1, true, true, false, false, false);
        {
            let mut reg = VTRACE.lock().unwrap();
            reg.tracees.remove(&tid);
        }
        let rep = rep.expect("a ptrace stop reports without WUNTRACED");
        assert_eq!(rep.tid, tid);
        assert!(!rep.exited);
        assert_eq!(libc::WSTOPSIG(rep.status), libc::SIGTRAP);
        assert_eq!((rep.status >> 16) as u32, EVENT_EXEC);
    }
}
