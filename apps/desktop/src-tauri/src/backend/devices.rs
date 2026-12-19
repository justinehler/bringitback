//! Sources: physical drives, opened disk images, SMART and volume unlocking.

use super::*;

impl Backend {
    /* ------------------------------- sources ------------------------------- */

    pub(super) fn refresh_physical(&self) -> Vec<DeviceDescriptor> {
        let list = bib_engine::list_devices().unwrap_or_default();
        *lock(&self.inner.physical) = list.clone();
        list
    }

    pub(super) fn physical_cached(&self) -> Vec<DeviceDescriptor> {
        let cached = lock(&self.inner.physical).clone();
        if cached.is_empty() {
            self.refresh_physical()
        } else {
            cached
        }
    }

    pub(super) fn image_devices(&self) -> Vec<DeviceInfo> {
        let unlocked = lock(&self.inner.unlocked).clone();
        let is_unlocked = |pid: &str| unlocked.contains_key(pid);
        let mut out: Vec<DeviceInfo> = lock(&self.inner.images)
            .iter()
            .map(|i| {
                convert::image_device(&i.id, &i.info, &is_unlocked, &|n| i.crypto.get(&n).cloned())
            })
            .collect();
        for d in &mut out {
            self.refresh_attached_probe(&d.id);
            self.decorate_device(d);
        }
        out
    }

    /// A physical drive with container probes, attached partitions and unlock state.
    pub(super) fn physical_info(
        &self,
        d: &DeviceDescriptor,
        smart: Option<&SmartHealth>,
    ) -> DeviceInfo {
        let mut info = convert::physical_device(d, smart);
        let unlocked = lock(&self.inner.unlocked).clone();
        let crypto = self.physical_containers(d);
        for p in &mut info.partitions {
            let n = convert::split_partition_id(&p.id).and_then(|(_, n)| n);
            if let Some(c) = n.and_then(|n| crypto.get(&n)) {
                p.encryption = Some(convert::container_encryption(
                    c,
                    unlocked.contains_key(&p.id),
                ));
            }
            if let Some(e) = p.encryption.as_mut() {
                if unlocked.contains_key(&p.id) {
                    e.locked = false;
                }
            }
        }
        self.refresh_attached_probe(&d.id);
        self.decorate_device(&mut info);
        info
    }

    pub(super) fn smart_for_devices(
        &self,
        devices: &[DeviceDescriptor],
    ) -> HashMap<String, SmartHealth> {
        const SMART_TTL: Duration = Duration::from_secs(60);
        let mut results = HashMap::new();
        let mut to_query = Vec::new();
        {
            let cache = lock(&self.inner.smart_cache);
            for d in devices {
                if d.is_optical
                    || matches!(
                        d.bus_type,
                        bib_io::BusType::Virtual | bib_io::BusType::Image
                    )
                {
                    continue;
                }
                if let Some((at, health)) = cache.get(&d.path) {
                    if at.elapsed() < SMART_TTL {
                        results.insert(d.path.clone(), health.clone());
                        continue;
                    }
                }
                to_query.push((d.path.clone(), d.name.clone()));
            }
        }
        if !to_query.is_empty() {
            let fetched: Vec<(String, SmartHealth)> = std::thread::scope(|s| {
                let handles: Vec<_> = to_query
                    .iter()
                    .map(|(path, model)| {
                        s.spawn(move || {
                            let mut health = read_smart_health(path);
                            health.enrich_smr(model);
                            (path.clone(), health)
                        })
                    })
                    .collect();
                handles.into_iter().filter_map(|h| h.join().ok()).collect()
            });
            let now = Instant::now();
            let mut cache = lock(&self.inner.smart_cache);
            for (path, health) in fetched {
                cache.insert(path.clone(), (now, health.clone()));
                results.insert(path, health);
            }
        }
        results
    }

    /// Physical drives (from the operating system) and every opened disk image.
    pub fn list_devices(&self) -> BridgeResult<Vec<DeviceInfo>> {
        let physical = self.refresh_physical();
        let smart = self.smart_for_devices(&physical);
        let mut out: Vec<DeviceInfo> = physical
            .iter()
            .map(|d| self.physical_info(d, smart.get(&d.path)))
            .collect();
        out.extend(self.image_devices());
        out.extend(self.virtual_devices());
        // External physical drives first (most common recovery target), then internal
        // drives (startup disk last), then user-opened disk images, assembled arrays and
        // OS virtual images.
        out.sort_by_key(|d| {
            match (
                d.virtual_info.is_some(),
                d.media,
                d.image_path.is_some(),
                d.is_internal,
                d.is_system,
            ) {
                (true, ..) => 4u8,
                (_, MediaKind::Image, true, _, _) => 3u8,
                (_, MediaKind::Image, false, _, _) => 5u8,
                (_, _, _, false, _) => 0u8,
                (_, _, _, true, false) => 1u8,
                (_, _, _, true, true) => 2u8,
            }
        });
        Ok(out)
    }

    /// Opens a disk image read-only and probes every partition with every driver: an
    /// image file (raw, DMG, VHD(X), VMDK, QCOW2, E01, `.sparseimage`, `.vdi`, `.aff4`,
    /// ...) or an Apple `.sparsebundle` directory.
    pub fn open_disk_image(&self, path: &str) -> BridgeResult<DeviceInfo> {
        let p = absolute(path)?;
        if !is_image_path(&p) {
            return Err(BridgeError::InvalidInput(if p.is_dir() {
                format!("“{path}” is a folder, not a disk image or .sparsebundle.")
            } else {
                format!("“{path}” isn't a disk image file.")
            }));
        }
        self.register_image(&p)
    }

    pub(super) fn register_image(&self, p: &Path) -> BridgeResult<DeviceInfo> {
        let canonical = std::fs::canonicalize(p)?;
        let source = Source::open(&canonical)?;
        let info = source.inspect(&self.inner.registry);
        let crypto = Self::probe_containers(&source, &info);
        drop(source);
        let id = format!("img-{:016x}", fnv64(&canonical.to_string_lossy()));
        {
            let mut images = lock(&self.inner.images);
            images.retain(|i| i.id != id);
            images.push(OpenedImage {
                id: id.clone(),
                path: canonical,
                info,
                crypto,
            });
        }
        self.image_devices()
            .into_iter()
            .find(|d| d.id == id)
            .ok_or_else(|| BridgeError::NotFound("The disk image disappeared.".into()))
    }

    /// The path to open for `device_id` and whether it is an image file.
    pub(super) fn device_path(&self, device_id: &str) -> BridgeResult<(PathBuf, bool)> {
        if let Some(i) = lock(&self.inner.images).iter().find(|i| i.id == device_id) {
            return Ok((i.path.clone(), true));
        }
        if lock(&self.inner.virtuals).contains_key(device_id) {
            return Ok((virtual_dev::virtual_path(device_id), false));
        }
        let find = |list: &[DeviceDescriptor]| {
            list.iter()
                .find(|d| d.id == device_id)
                .map(|d| PathBuf::from(&d.path))
        };
        find(&self.physical_cached())
            .or_else(|| find(&self.refresh_physical()))
            .map(|p| (p, false))
            .ok_or_else(|| BridgeError::NotFound("That drive is no longer connected.".into()))
    }

    /// Cached metadata for `device_id` (no OS re-enumeration).
    pub(super) fn device_info_cached(&self, device_id: &str) -> Option<DeviceInfo> {
        if let Some(img) = self.image_devices().into_iter().find(|d| d.id == device_id) {
            return Some(img);
        }
        if let Some(v) = lock(&self.inner.virtuals).get(device_id).cloned() {
            return self.virtual_device_info(&v);
        }
        let desc = self
            .physical_cached()
            .into_iter()
            .find(|d| d.id == device_id)?;
        let smart = lock(&self.inner.smart_cache)
            .get(&desc.path)
            .map(|(_, h)| h.clone());
        Some(self.physical_info(&desc, smart.as_ref()))
    }

    /// Unlocks an encrypted volume with a password or recovery key. The secret is kept
    /// in memory for this run only, to scan and read the volume.
    pub fn unlock_volume(&self, req: UnlockRequest) -> BridgeResult<Vec<DeviceInfo>> {
        virtual_dev::pid_device(&req.partition_id)
            .ok_or_else(|| BridgeError::InvalidInput("Unknown volume.".into()))?;
        if req.secret.len() > 4096 {
            return Err(BridgeError::InvalidInput("That secret is too long.".into()));
        }
        if self.container_for(&req.partition_id).is_some() {
            // Already unlocked in this run.
            return self.list_devices();
        }
        let block = self.open_block(&req.partition_id)?;
        // LUKS and BitLocker carry signatures: unlock the container itself.
        let probe = bib_crypto::probe_encrypted_container(block.device.as_ref());
        if let Some(info) = probe.clone().filter(|c| c.certain) {
            self.unlock_container(&req, block, info)?;
            return self.list_devices();
        }
        // Filesystem-level encryption (APFS FileVault, ZFS native encryption, bcachefs),
        // else a VeraCrypt guess. Multi-device pools (e.g. ZFS RAID-Z / multi-vdev) must
        // open across all member devices so encrypted datasets can be discovered and unlocked.
        let open_res = if block.extra_devices.is_empty() {
            self.inner.registry.open_best(Arc::clone(&block.device))
        } else {
            let mut all_devs = Vec::with_capacity(1 + block.extra_devices.len());
            all_devs.push(Arc::clone(&block.device));
            all_devs.extend(block.extra_devices.iter().cloned());
            self.inner.registry.open_multi_best(all_devs)
        };
        let mut fs = match open_res {
            Ok((_, fs)) if fs.info().encrypted => fs,
            Ok(_) => {
                return Err(BridgeError::InvalidInput(
                    "This volume isn't encrypted.".into(),
                ))
            }
            Err(e) => {
                return match probe {
                    Some(info) => {
                        self.unlock_container(&req, block, info)?;
                        self.list_devices()
                    }
                    None => Err(BridgeError::Unsupported(format!(
                        "This volume can't be opened: {e}"
                    ))),
                };
            }
        };
        let fs_kind = fs.info().kind;
        let creds = match (req.method, fs_kind) {
            // bcachefs only has a passphrase: accept it from either field.
            (_, EngineFs::Bcachefs) => UnlockCredentials {
                password: Some(req.secret),
                recovery_key: None,
            },
            (UnlockMethod::Password, _) => UnlockCredentials {
                password: Some(req.secret),
                recovery_key: None,
            },
            // ZFS: the raw 32-byte wrapping key as 64 hex digits (spaces tolerated).
            (UnlockMethod::RecoveryKey, EngineFs::Zfs) => UnlockCredentials {
                password: None,
                recovery_key: Some(req.secret.split_whitespace().collect::<String>()),
            },
            (UnlockMethod::RecoveryKey, _) => UnlockCredentials {
                password: None,
                recovery_key: Some(req.secret),
            },
        };
        // ZFS fails with `BadCredentials` unless the key opens at least one dataset.
        fs.unlock(&creds).map_err(bib_engine::EngineError::from)?;
        drop(fs);
        self.remember_unlock(&req.partition_id, creds);
        self.list_devices()
    }

    /// Keeps the credentials that unlocked `partition_id` for this run (scans, previews,
    /// mounts, backup diffs and exports of the volume read through them) and refreshes
    /// the open scans of that volume.
    pub(super) fn remember_unlock(&self, partition_id: &str, creds: UnlockCredentials) {
        lock(&self.inner.unlocked).insert(partition_id.to_string(), creds.clone());
        // Scans of this volume can now read contents too. Collect them first and reset
        // their views with the sessions lock released (a reset waits for in-flight reads).
        let affected: Vec<Arc<ScanHandle>> = lock(&self.inner.sessions)
            .values()
            .filter(|h| Self::scan_volume_id(h) == partition_id)
            .cloned()
            .collect();
        for h in affected {
            *lock(&h.creds) = Some(creds.clone());
            Self::reset_views(&h);
        }
    }

    /// The wire id of the volume a scan reads (`<device>:whole` for whole-device scans).
    pub(super) fn scan_volume_id(h: &ScanHandle) -> String {
        h.partition_id
            .clone()
            .unwrap_or_else(|| partition_id(&h.device_id, None))
    }

    /// Unlock credentials kept for a volume (a partition, or the whole device).
    pub(super) fn creds_for(
        &self,
        device_id: &str,
        partition: Option<&str>,
    ) -> Option<UnlockCredentials> {
        let key = partition
            .map(str::to_string)
            .unwrap_or_else(|| partition_id(device_id, None));
        lock(&self.inner.unlocked).get(&key).cloned()
    }
}
