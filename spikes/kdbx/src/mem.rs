//! Process memory counters (private working set, commit, peaks) via the `windows` crate.
use std::mem::{size_of, zeroed};
use windows::Win32::System::Memory::{GetProcessHeap, HeapCompact, SetProcessWorkingSetSizeEx, HEAP_FLAGS};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
};
use windows::Win32::System::Threading::GetCurrentProcess;

#[derive(Clone, Copy, Default)]
pub struct Mem {
    pub private_ws: usize,
    pub ws: usize,
    pub commit: usize,
    pub peak_ws: usize,
    pub peak_commit: usize,
}

pub fn snapshot() -> Mem {
    unsafe {
        let mut c: PROCESS_MEMORY_COUNTERS_EX2 = zeroed();
        c.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut c as *mut _ as *mut PROCESS_MEMORY_COUNTERS,
            size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        )
        .expect("GetProcessMemoryInfo");
        Mem {
            private_ws: c.PrivateWorkingSetSize as usize,
            ws: c.WorkingSetSize,
            commit: c.PrivateUsage as usize,
            peak_ws: c.PeakWorkingSetSize,
            peak_commit: c.PeakPagefileUsage,
        }
    }
}

pub fn heap_compact() {
    unsafe {
        let h = GetProcessHeap().expect("heap");
        HeapCompact(h, HEAP_FLAGS(0));
    }
}

pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, Default::default());
    }
}

pub fn kb(v: usize) -> String {
    format!("{}", v / 1024)
}

pub fn row(stage: &str, m: &Mem) {
    println!(
        "| {stage} | {} | {} | {} | {} |",
        kb(m.private_ws),
        kb(m.commit),
        kb(m.peak_ws),
        kb(m.peak_commit)
    );
}
