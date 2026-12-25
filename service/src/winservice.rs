//! Windows service: install/uninstall/start/stop, and the code that runs when
//! the Service Control Manager starts us.

pub const SERVICE_NAME: &str = "MetrrGuardDNS";
pub const DISPLAY_NAME: &str = "MetrrGuard DNS Filter";
pub const DESCRIPTION: &str =
    "Blocks ads, trackers and malware for every app by filtering DNS. Stopping it restores your normal DNS settings.";

#[cfg(windows)]
pub use win::*;

#[cfg(windows)]
mod win {
    use std::ffi::{OsStr, OsString};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result};
    use windows_service::service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{DESCRIPTION, DISPLAY_NAME, SERVICE_NAME};

    define_windows_service!(ffi_service_main, service_main);

    /// Hand control to the Service Control Manager. Only returns when the service stops.
    pub fn run_dispatcher() -> Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .context("this command is run by Windows; use `metrrguard-dns run` to run it yourself")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = run_service() {
            tracing::error!("service failed: {e:#}");
        }
    }

    fn status(state: ServiceState, exit: u32, wait: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn run_service() -> Result<()> {
        // The bool says whether to restore system DNS: yes when the service is
        // stopped, no when Windows is shutting down (we start again at boot).
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<bool>();
        let mut stop_tx = Some(stop_tx);
        let handler = move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Some(tx) = stop_tx.take() {
                    let _ = tx.send(matches!(event, ServiceControl::Stop));
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(SERVICE_NAME, handler)?;
        handle.set_service_status(status(ServiceState::StartPending, 0, Duration::from_secs(20)))?;

        let result = (|| -> Result<()> {
            let cfg = crate::load_config(None)?;
            let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            let h = handle;
            rt.block_on(async move {
                let shutdown = async move {
                    let restore = stop_rx.await.unwrap_or(true);
                    let _ = h.set_service_status(status(ServiceState::StopPending, 0, Duration::from_secs(30)));
                    restore
                };
                let opts = crate::app::RunOptions {
                    service_mode: true,
                    echo: false,
                    force_manage_dns: false,
                };
                // Report "running" once listeners are up; run() does that work first.
                let _ = h.set_service_status(status(ServiceState::Running, 0, Duration::default()));
                crate::app::run(cfg, opts, shutdown).await
            })
        })();

        let code = if result.is_ok() { 0 } else { 1 };
        if let Err(e) = &result {
            tracing::error!("{e:#}");
        }
        handle.set_service_status(status(ServiceState::Stopped, code, Duration::default()))?;
        result
    }

    fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
        ServiceManager::local_computer(None::<&str>, access)
            .context("opening the Service Control Manager (run as administrator)")
    }

    /// Register (or update) the service, set restart-on-failure, and optionally start it.
    pub fn install(start: bool) -> Result<()> {
        let exe = std::env::current_exe()?;
        let m = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: vec![OsString::from("service")],
            dependencies: vec![],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG;
        let service = match m.open_service(SERVICE_NAME, access) {
            Ok(s) => {
                // Upgrade: point the existing service at this exe.
                stop_and_wait(&s)?;
                s.change_config(&info)?;
                s
            }
            Err(_) => m.create_service(&info, access).context("creating the service")?,
        };
        service.set_description(DESCRIPTION)?;
        // Watchdog: restart after 5 s on the first three failures in a day.
        let restart = ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(5),
        };
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart.clone(), restart.clone(), restart]),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;
        println!("Installed service \"{DISPLAY_NAME}\".");
        if start {
            service.start(&[] as &[&OsStr]).context("starting the service")?;
            wait_for(&service, ServiceState::Running, Duration::from_secs(30))?;
            println!("Service started.");
        }
        Ok(())
    }

    /// Stop and remove the service. Stopping it restores system DNS.
    pub fn uninstall() -> Result<()> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        match m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
            Ok(s) => {
                stop_and_wait(&s)?;
                s.delete()?;
                println!("Removed service \"{DISPLAY_NAME}\".");
            }
            Err(_) => println!("Service was not installed."),
        }
        Ok(())
    }

    pub fn start() -> Result<()> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let s = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START)?;
        if s.query_status()?.current_state != ServiceState::Running {
            s.start(&[] as &[&OsStr])?;
            wait_for(&s, ServiceState::Running, Duration::from_secs(30))?;
        }
        Ok(())
    }

    pub fn stop() -> Result<()> {
        let m = manager(ServiceManagerAccess::CONNECT)?;
        let s = m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
        stop_and_wait(&s)
    }

    /// "running", "stopped", "not-installed", ...
    pub fn state() -> String {
        let Ok(m) = manager(ServiceManagerAccess::CONNECT) else {
            return "unknown".into();
        };
        match m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Ok(s) => match s.query_status().map(|st| st.current_state) {
                Ok(ServiceState::Running) => "running".into(),
                Ok(ServiceState::Stopped) => "stopped".into(),
                Ok(ServiceState::StartPending) => "starting".into(),
                Ok(ServiceState::StopPending) => "stopping".into(),
                Ok(other) => format!("{other:?}").to_lowercase(),
                Err(_) => "unknown".into(),
            },
            Err(_) => "not-installed".into(),
        }
    }

    fn stop_and_wait(s: &windows_service::service::Service) -> Result<()> {
        if s.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        let _ = s.stop();
        wait_for(s, ServiceState::Stopped, Duration::from_secs(30))
    }

    fn wait_for(s: &windows_service::service::Service, want: ServiceState, max: Duration) -> Result<()> {
        let start = Instant::now();
        loop {
            let st = s.query_status()?.current_state;
            if st == want {
                return Ok(());
            }
            if start.elapsed() > max {
                anyhow::bail!("service is {st:?}, expected {want:?}");
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}
