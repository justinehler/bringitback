//! A set of drivers and confidence-ranked probing.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use bib_io::BlockDevice;

use crate::driver::{FilesystemDriver, MountedFs};
use crate::error::BibFsError;
use crate::types::{FilesystemKind, ProbeResult};

/// A driver that recognized a device, with its probe result.
#[derive(Debug, Clone)]
pub struct ProbeMatch {
    /// The driver.
    pub driver: Arc<dyn FilesystemDriver>,
    /// What it found.
    pub result: ProbeResult,
}

/// Every registered filesystem driver.
#[derive(Debug, Clone, Default)]
pub struct DriverRegistry {
    drivers: Vec<Arc<dyn FilesystemDriver>>,
}

impl DriverRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a driver. Registration order breaks confidence ties in
    /// [`probe_all`](Self::probe_all).
    pub fn register(&mut self, driver: Arc<dyn FilesystemDriver>) {
        self.drivers.push(driver);
    }

    /// Builder form of [`register`](Self::register).
    pub fn with(mut self, driver: Arc<dyn FilesystemDriver>) -> Self {
        self.register(driver);
        self
    }

    /// The registered drivers, in registration order.
    pub fn drivers(&self) -> &[Arc<dyn FilesystemDriver>] {
        &self.drivers
    }

    /// The first driver whose `supported_kinds` contains `kind`.
    pub fn driver_for(&self, kind: FilesystemKind) -> Option<Arc<dyn FilesystemDriver>> {
        self.drivers
            .iter()
            .find(|d| d.kind() == kind || d.supported_kinds().contains(&kind))
            .cloned()
    }

    /// Probes `dev` with every driver and returns the matches, most confident first.
    ///
    /// A driver that panics while probing is treated as "not recognized", so one buggy
    /// driver cannot take down a whole scan.
    pub fn probe_all(&self, dev: &dyn BlockDevice) -> Vec<ProbeMatch> {
        let mut out: Vec<ProbeMatch> = self
            .drivers
            .iter()
            .filter_map(|d| {
                let result = catch_unwind(AssertUnwindSafe(|| d.probe(dev))).ok()??;
                Some(ProbeMatch {
                    driver: Arc::clone(d),
                    result,
                })
            })
            .collect();
        // Stable sort keeps registration order among equal confidences.
        out.sort_by_key(|m| std::cmp::Reverse(m.result.confidence));
        out
    }

    /// The most confident match, if any.
    pub fn best_match(&self, dev: &dyn BlockDevice) -> Option<ProbeMatch> {
        self.probe_all(dev).into_iter().next()
    }

    /// Opens `dev` with the most confident driver.
    pub fn open_best(
        &self,
        dev: Arc<dyn BlockDevice>,
    ) -> Result<(ProbeMatch, Box<dyn MountedFs>), BibFsError> {
        let m = self
            .best_match(dev.as_ref())
            .ok_or_else(|| BibFsError::NotFound("no driver recognized the device".into()))?;
        let fs = m.driver.open(dev)?;
        Ok((m, fs))
    }

    /// Opens a multi-device pool `devs` with the most confident driver matched on the
    /// first readable device (using [`FilesystemDriver::open_multi`]).
    pub fn open_multi_best(
        &self,
        devs: Vec<Arc<dyn BlockDevice>>,
    ) -> Result<(ProbeMatch, Box<dyn MountedFs>), BibFsError> {
        let m = devs
            .iter()
            .find_map(|d| self.best_match(d.as_ref()))
            .ok_or_else(|| BibFsError::NotFound("no driver recognized any pool member".into()))?;
        let fs = m.driver.open_multi(devs)?;
        Ok((m, fs))
    }
}
