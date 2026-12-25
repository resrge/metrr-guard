//! Which app made a lookup.
//!
//! Every lookup reaches MetrrGuard from the Windows DNS Client service, so the
//! packet itself says nothing about the app. Instead we listen to the
//! Microsoft-Windows-DNS-Client ETW provider: event 3006 is written in the
//! calling app's process when it asks Windows for a name. We remember
//! name -> process for a few seconds and the resolver looks the name up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

const KEEP: Duration = Duration::from_secs(5);
const MAX_ENTRIES: usize = 4096;

#[derive(Default)]
pub struct ProcMap {
    recent: Mutex<HashMap<String, (String, Instant)>>,
    pub active: std::sync::atomic::AtomicBool,
}

impl ProcMap {
    pub fn new() -> Arc<ProcMap> {
        Arc::new(ProcMap::default())
    }

    /// Record that `app` asked for `name` just now.
    pub fn note(&self, name: &str, app: String) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut m = self.recent.lock();
        if m.len() >= MAX_ENTRIES {
            let now = Instant::now();
            m.retain(|_, (_, t)| now.duration_since(*t) < KEEP);
            if m.len() >= MAX_ENTRIES {
                m.clear();
            }
        }
        m.insert(name, (app, Instant::now()));
    }

    /// The app that most recently asked for `name`, if within the last few seconds.
    pub fn lookup(&self, name: &str) -> Option<String> {
        let m = self.recent.lock();
        let (app, t) = m.get(name)?;
        (t.elapsed() < KEEP).then(|| app.clone())
    }
}

/// Start listening to DNS-Client ETW events (Windows only, needs admin).
#[cfg(windows)]
pub fn start(map: Arc<ProcMap>) {
    win::start(map);
}

#[cfg(not(windows))]
pub fn start(_map: Arc<ProcMap>) {
    tracing::info!("app detection is only available on Windows");
}

#[cfg(windows)]
mod win {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::UserTrace;
    use ferrisetw::EventRecord;
    use parking_lot::Mutex;

    use super::ProcMap;

    const SESSION: &str = "MetrrGuard-DnsClient";
    const DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
    const EVENT_QUERY: u16 = 3006;

    pub fn start(map: Arc<ProcMap>) {
        std::thread::Builder::new()
            .name("etw-dns-client".into())
            .spawn(move || run(map))
            .ok();
    }

    fn run(map: Arc<ProcMap>) {
        // A session left over from a crash would block ours; stop it first.
        let _ = crate::winutil::hidden_command("logman")
            .args(["stop", SESSION, "-ets"])
            .output();

        let names: Arc<Mutex<HashMap<u32, (String, Instant)>>> = Arc::default();
        let m = map.clone();
        let provider = Provider::by_guid(DNS_CLIENT)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                if record.event_id() != EVENT_QUERY {
                    return;
                }
                let Ok(schema) = locator.event_schema(record) else { return };
                let parser = Parser::create(record, &schema);
                let Ok(query) = parser.try_parse::<String>("QueryName") else { return };
                let pid = record.process_id();
                if let Some(app) = exe_name(&names, pid) {
                    m.note(&query, app);
                }
            })
            .build();

        match UserTrace::new().named(SESSION.to_string()).enable(provider).start_and_process() {
            Ok(trace) => {
                map.active.store(true, Ordering::Relaxed);
                tracing::info!("app detection running");
                // Keep the trace alive for the life of the process.
                std::mem::forget(trace);
            }
            Err(e) => tracing::warn!("app detection unavailable: {e:?}"),
        }
    }

    /// Exe file name for a process id, cached for a minute (pids get reused).
    fn exe_name(cache: &Mutex<HashMap<u32, (String, Instant)>>, pid: u32) -> Option<String> {
        if let Some((n, t)) = cache.lock().get(&pid) {
            if t.elapsed() < Duration::from_secs(60) {
                return Some(n.clone());
            }
        }
        let name = query_exe(pid)?;
        let mut c = cache.lock();
        if c.len() > 2048 {
            c.clear();
        }
        c.insert(pid, (name.clone(), Instant::now()));
        Some(name)
    }

    fn query_exe(pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if pid == 0 {
            return None;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            path.rsplit(['\\', '/']).next().map(|s| s.to_ascii_lowercase())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn note_and_lookup() {
        let m = ProcMap::new();
        m.note("Ads.Example.com.", "chrome.exe".into());
        assert_eq!(m.lookup("ads.example.com").as_deref(), Some("chrome.exe"));
        assert_eq!(m.lookup("other.com"), None);
    }
}
