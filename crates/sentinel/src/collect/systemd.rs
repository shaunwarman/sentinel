//! Unit state from systemd over D-Bus (zbus, pure Rust): `ActiveState` and,
//! for services, `NRestarts`. Reading these properties needs no privileges.
//!
//! Series: `systemd.unit_failed{unit}` (1 when failed) and
//! `systemd.restarts{unit}` (a counter; the restart-loop rule looks at its
//! change over 15 minutes).

use std::time::Duration;

use tokio::sync::watch;
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;
use zbus::Connection;

use super::Gauges;
use crate::metrics::key;

const DEST: &str = "org.freedesktop.systemd1";

pub struct SystemdCollector {
    pub units: Vec<String>,
    pub every: Duration,
    pub gauges: Gauges,
}

async fn proxy<'a>(
    conn: &Connection,
    path: OwnedObjectPath,
    iface: &'static str,
) -> zbus::Result<zbus::Proxy<'a>> {
    zbus::proxy::Builder::new(conn)
        .destination(DEST)?
        .path(path)?
        .interface(iface)?
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

impl SystemdCollector {
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        if self.units.is_empty() {
            return;
        }
        let mut delay = Duration::from_secs(5);
        loop {
            match Connection::system().await {
                Ok(conn) => {
                    delay = Duration::from_secs(5);
                    loop {
                        if let Err(e) = self.poll(&conn).await {
                            tracing::warn!(error = %e, "systemd D-Bus poll failed; reconnecting");
                            break;
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(self.every) => {}
                            _ = shutdown.changed() => return,
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "cannot connect to the system bus; retrying in {delay:?}")
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(delay) => {}
                _ = shutdown.changed() => return,
            }
            delay = (delay * 2).min(Duration::from_secs(600));
        }
    }

    async fn poll(&self, conn: &Connection) -> zbus::Result<()> {
        let mgr = proxy(
            conn,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1")?,
            "org.freedesktop.systemd1.Manager",
        )
        .await?;
        let valid = self.every * 3;
        for unit in &self.units {
            let path: OwnedObjectPath = match mgr.call("LoadUnit", &(unit.as_str(),)).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(unit, error = %e, "cannot load unit");
                    continue;
                }
            };
            let u = proxy(conn, path.clone(), "org.freedesktop.systemd1.Unit").await?;
            let load: String = u.get_property("LoadState").await?;
            if load == "not-found" {
                tracing::warn!(unit, "watched unit does not exist");
                continue;
            }
            let active: String = u.get_property("ActiveState").await?;
            let failed = if active == "failed" { 1.0 } else { 0.0 };
            self.gauges
                .set(key("systemd.unit_failed", &[("unit", unit)]), failed, valid);
            if unit.ends_with(".service") {
                let s = proxy(conn, path, "org.freedesktop.systemd1.Service").await?;
                let n: u32 = s.get_property("NRestarts").await?;
                self.gauges
                    .set(key("systemd.restarts", &[("unit", unit)]), n as f64, valid);
            }
        }
        Ok(())
    }
}
