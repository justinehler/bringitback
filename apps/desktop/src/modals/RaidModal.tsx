import { useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowDown, ArrowUp, Boxes, CheckCircle2, HardDrive, Info, OctagonAlert, Plus, SearchCheck, X } from "lucide-react";
import { bridge, type DeviceInfo, type RaidCandidateInfo, type RaidLevel, type VirtualKind } from "@/api/bridge";
import { Button, Callout, Checkbox, FsPill, IconButton, Modal, Segmented, Spinner, Tag, cx } from "@/components/ui";
import { formatBytes } from "@/lib/format";
import { useApp } from "@/state/store";

/** Plain-language names for each kind of multi-disk volume. */
export const VIRTUAL_KIND: Record<VirtualKind, { label: string; about: string }> = {
  md: { label: "Linux RAID (mdadm)", about: "Software RAID used by Linux and most home NAS boxes." },
  lvm: { label: "LVM2 volume group", about: "Linux's volume manager: drives pooled into flexible logical volumes." },
  appleRaid: { label: "AppleRAID", about: "A RAID set made with macOS Disk Utility." },
  coreStorage: { label: "Core Storage", about: "Apple's older volume manager, used by Fusion Drives and early FileVault." },
  ldm: { label: "Windows dynamic disk", about: "Spanned, striped or mirrored volumes made in Windows Disk Management." },
  storageSpaces: { label: "Storage Spaces", about: "A Windows Storage Spaces pool built from several drives." },
  manualRaid: { label: "Manual RAID", about: "Put together from the settings you entered." },
};

type Tab = "auto" | "manual";
type ManualLevel = Exclude<RaidLevel, "linear">;

const LEVELS: Array<{ value: ManualLevel; label: string; about: string; min: number }> = [
  { value: "raid0", label: "RAID 0", about: "Striped, no redundancy: every disk is needed.", min: 2 },
  { value: "raid1", label: "RAID 1", about: "Mirrored: each disk holds a full copy.", min: 2 },
  { value: "raid4", label: "RAID 4", about: "Striped with one dedicated parity disk: one disk may be missing.", min: 3 },
  { value: "raid5", label: "RAID 5", about: "Striped with rotating parity: one disk may be missing.", min: 3 },
  { value: "raid6", label: "RAID 6", about: "Striped with double parity: up to two disks may be missing.", min: 4 },
  { value: "raid10", label: "RAID 10", about: "Mirrored pairs, striped together: one disk may be missing.", min: 4 },
];

const KiB = 1024;
const CHUNKS = [
  { value: "64", label: "64 KiB" },
  { value: "128", label: "128 KiB" },
  { value: "256", label: "256 KiB" },
  { value: "512", label: "512 KiB" },
  { value: "1024", label: "1 MiB" },
] as const;
type Chunk = (typeof CHUNKS)[number]["value"];

const PARITY_LAYOUTS = [
  { value: "left-symmetric", label: "Left symmetric (Linux default)" },
  { value: "left-asymmetric", label: "Left asymmetric" },
  { value: "right-symmetric", label: "Right symmetric" },
  { value: "right-asymmetric", label: "Right asymmetric" },
  { value: "parity-first", label: "Parity first" },
  { value: "parity-last", label: "Parity last" },
];
const RAID4_LAYOUTS = PARITY_LAYOUTS.filter((l) => l.value.startsWith("parity"));
const RAID10_LAYOUTS = [
  { value: "n2", label: "Near (n2, Linux default)" },
  { value: "f2", label: "Far (f2)" },
  { value: "o2", label: "Offset (o2)" },
];

const layoutsFor = (level: ManualLevel) => (level === "raid4" ? RAID4_LAYOUTS : level === "raid5" || level === "raid6" ? PARITY_LAYOUTS : level === "raid10" ? RAID10_LAYOUTS : []);
const defaultLayout = (level: ManualLevel) => (level === "raid4" ? "parity-last" : level === "raid10" ? "n2" : level === "raid5" || level === "raid6" ? "left-symmetric" : null);
const tolerated = (level: ManualLevel, n: number) => (level === "raid1" ? n - 1 : level === "raid4" || level === "raid5" || level === "raid10" ? 1 : level === "raid6" ? 2 : 0);

interface Source {
  id: string;
  label: string;
  sub: string;
  size: number;
  nested: boolean;
}

/** Whole drives and their partitions, in drive order. Arrays can be built from either. */
function sourcesOf(devices: DeviceInfo[]): Source[] {
  const out: Source[] = [];
  for (const d of devices) {
    if (d.media === "image" && d.imagePath == null && !d.virtualInfo) continue;
    out.push({ id: d.id, label: d.name, sub: d.virtualInfo ? d.virtualInfo.detail : d.media === "image" ? "Disk image" : d.node, size: d.size, nested: false });
    for (const p of d.partitions) {
      if (p.role === "System") continue;
      out.push({ id: p.id, label: p.name, sub: `${d.name} · ${p.node}`, size: p.size, nested: true });
    }
  }
  return out;
}

/**
 * Assembles software RAID sets and volume groups from their member drives,
 * read-only, so the combined volume can be scanned like a normal drive.
 */
export function RaidModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const devices = useApp((s) => s.devices);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const sources = useMemo(() => sourcesOf(devices), [devices]);
  const byId = useMemo(() => new Map(sources.map((s) => [s.id, s])), [sources]);

  const [tab, setTab] = useState<Tab>("auto");
  const [busy, setBusy] = useState<"probe" | "assemble" | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Auto-detect
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [candidates, setCandidates] = useState<RaidCandidateInfo[] | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(new Set());

  // Manual
  const [level, setLevel] = useState<ManualLevel>("raid5");
  const [chunk, setChunk] = useState<Chunk>("512");
  const [layout, setLayout] = useState<string | null>(defaultLayout("raid5"));
  const [members, setMembers] = useState<Array<string | null>>([]);
  const [name, setName] = useState("");
  const openSeq = useRef(0);

  useEffect(() => {
    openSeq.current++;
    if (!open) return;
    setTab("auto");
    setBusy(null);
    setError(null);
    setPicked(new Set());
    setCandidates(null);
    setChosen(new Set());
    setLevel("raid5");
    setChunk("512");
    setLayout(defaultLayout("raid5"));
    setMembers([]);
    setName("");
  }, [open]);

  const togglePick = (id: string, on: boolean) => {
    setPicked((prev) => {
      const next = new Set(prev);
      if (on) next.add(id);
      else next.delete(id);
      return next;
    });
    setCandidates(null);
    setError(null);
  };

  const probe = async () => {
    if (picked.size === 0 || busy) return;
    const seq = openSeq.current;
    setBusy("probe");
    setError(null);
    try {
      const found = await bridge().probeRaidMembers([...picked]);
      if (seq !== openSeq.current) return;
      setCandidates(found);
      setChosen(new Set(found.filter((c) => c.available && !c.deviceId).map((c) => c.id)));
    } catch (err) {
      if (seq !== openSeq.current) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (seq === openSeq.current) setBusy(null);
    }
  };

  const finish = async (created: DeviceInfo[]) => {
    await refreshDevices();
    const names = created.map((d) => `“${d.name}”`).join(", ");
    toast(created.length ? `Assembled ${names}. It's listed with your drives, ready to scan.` : "Nothing new to assemble", created.length ? "success" : "neutral");
    onClose();
  };

  const assembleAuto = async () => {
    if (chosen.size === 0 || busy) return;
    setBusy("assemble");
    setError(null);
    try {
      await finish(await bridge().assembleVirtualArray({ deviceIds: [...picked], candidateIds: [...chosen] }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const levelInfo = LEVELS.find((l) => l.value === level)!;
  const missing = members.filter((m) => m === null).length;
  const maxMissing = tolerated(level, members.length);
  const allowsMissing = level !== "raid0";
  const manualProblem =
    members.length < levelInfo.min
      ? `${levelInfo.label} needs at least ${levelInfo.min} disks (including missing ones).`
      : missing > maxMissing
        ? `${levelInfo.label} can rebuild at most ${maxMissing} missing ${maxMissing === 1 ? "disk" : "disks"} here.`
        : missing === members.length
          ? "Add at least one real disk."
          : null;

  const assembleManual = async () => {
    if (manualProblem || busy) return;
    setBusy("assemble");
    setError(null);
    try {
      const created = await bridge().assembleVirtualArray({
        manual: { level, chunkSize: level === "raid1" ? null : Number(chunk) * KiB, layout: layoutsFor(level).length ? layout : null, memberOrder: members },
        name: name.trim() || null,
      });
      await finish(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const move = (i: number, d: -1 | 1) =>
    setMembers((m) => {
      const j = i + d;
      if (j < 0 || j >= m.length) return m;
      const next = [...m];
      [next[i], next[j]] = [next[j]!, next[i]!];
      return next;
    });

  const unused = sources.filter((s) => !members.includes(s.id));

  return (
    <Modal
      open={open}
      onClose={onClose}
      dismissable={busy !== "assemble"}
      width={620}
      icon={<Boxes size={16} className="text-accent" />}
      title="RAID & LVM"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy === "assemble"}>
            Cancel
          </Button>
          {tab === "auto" ? (
            candidates && candidates.length > 0 ? (
              <Button variant="primary" disabled={chosen.size === 0 || !!busy} onClick={() => void assembleAuto()} icon={busy === "assemble" ? <Spinner size={13} /> : undefined}>
                Assemble & mount
              </Button>
            ) : (
              <Button variant="primary" disabled={picked.size === 0 || !!busy} onClick={() => void probe()} icon={busy === "probe" ? <Spinner size={13} /> : <SearchCheck size={14} />}>
                Probe members
              </Button>
            )
          ) : (
            <Button variant="primary" disabled={!!manualProblem || !!busy} onClick={() => void assembleManual()} icon={busy === "assemble" ? <Spinner size={13} /> : undefined}>
              Assemble virtual array
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <p className="text-[12.5px] text-muted">
          Some volumes are spread across several drives, like a NAS or a Linux server. Pick the drives that belong together and BringItBack will combine them, read-only, into one drive you can scan.
        </p>
        <Segmented
          label="Assembly mode"
          value={tab}
          onChange={(t) => {
            setTab(t);
            setError(null);
          }}
          options={[
            { value: "auto", label: "Auto-detect" },
            { value: "manual", label: "Manual RAID", title: "For arrays whose RAID information is missing or damaged" },
          ]}
        />

        {error && (
          <Callout tone="danger" icon={<OctagonAlert size={16} />} title="Couldn't assemble">
            {error}
          </Callout>
        )}

        {tab === "auto" ? (
          <>
            <section className="flex flex-col gap-2">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[12.5px] font-semibold">Member drives</h3>
                <span className="text-[11.5px] text-subtle">{picked.size ? `${picked.size} selected` : "Pick every drive or partition from the array"}</span>
              </div>
              <div className="scroll-quiet flex max-h-[240px] flex-col overflow-y-auto rounded-[9px] border border-line">
                {sources.length === 0 && <p className="px-3 py-3 text-[12.5px] text-muted">No drives connected.</p>}
                {sources.map((s) => (
                  <label key={s.id} className={cx("flex cursor-default items-center gap-3 border-b border-line py-2 pr-3 last:border-b-0 hover:bg-hover", s.nested ? "pl-9" : "pl-3", picked.has(s.id) && "bg-accent-soft/60")}>
                    <Checkbox checked={picked.has(s.id)} onChange={(v) => togglePick(s.id, v)} label={s.label} />
                    {!s.nested && <HardDrive size={14} className="shrink-0 text-subtle" />}
                    <span className="min-w-0 flex-1">
                      <span className={cx("block truncate text-[12.5px]", !s.nested && "font-medium")}>{s.label}</span>
                      <span className="block truncate font-mono text-[10.5px] text-subtle">{s.sub}</span>
                    </span>
                    <span className="font-mono text-[11px] text-subtle">{formatBytes(s.size)}</span>
                  </label>
                ))}
              </div>
            </section>

            {candidates && candidates.length === 0 && (
              <Callout tone="info" icon={<Info size={15} />} title="No RAID or LVM information found">
                These drives don't carry RAID or LVM information we can read. If you know how the array was set up, try{" "}
                <button type="button" className="font-medium text-accent hover:underline" onClick={() => setTab("manual")}>
                  Manual RAID
                </button>
                .
              </Callout>
            )}

            {candidates && candidates.length > 0 && (
              <section className="flex flex-col gap-2">
                <h3 className="text-[12.5px] font-semibold">Found</h3>
                <div className="flex flex-col overflow-hidden rounded-[9px] border border-line">
                  {candidates.map((c) => (
                    <CandidateRow
                      key={c.id}
                      c={c}
                      checked={chosen.has(c.id)}
                      onChange={(v) =>
                        setChosen((prev) => {
                          const next = new Set(prev);
                          if (v) next.add(c.id);
                          else next.delete(c.id);
                          return next;
                        })
                      }
                    />
                  ))}
                </div>
              </section>
            )}
          </>
        ) : (
          <>
            <section className="flex flex-col gap-2">
              <h3 className="text-[12.5px] font-semibold">RAID level</h3>
              <div className="overflow-x-auto">
                <Segmented
                  label="RAID level"
                  size="sm"
                  value={level}
                  onChange={(l) => {
                    setLevel(l);
                    setLayout(defaultLayout(l));
                    if (l === "raid0") setMembers((m) => m.filter((x) => x !== null));
                  }}
                  options={LEVELS.map((l) => ({ value: l.value, label: l.label }))}
                />
              </div>
              <p className="text-[11.5px] text-subtle">{levelInfo.about}</p>
            </section>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              {level !== "raid1" && (
                <section className="flex flex-col gap-2">
                  <h3 className="text-[12.5px] font-semibold">Chunk size</h3>
                  <select
                    aria-label="Chunk size"
                    value={chunk}
                    onChange={(e) => setChunk(e.target.value as Chunk)}
                    className="h-8 rounded-[7px] border border-line-strong bg-surface px-2 text-[12.5px] outline-none focus:border-accent focus:ring-2 focus:ring-accent/20"
                  >
                    {CHUNKS.map((c) => (
                      <option key={c.value} value={c.value}>
                        {c.label}
                        {c.value === "512" ? " (Linux default)" : ""}
                      </option>
                    ))}
                  </select>
                  <p className="text-[11.5px] leading-snug text-subtle">How much data goes on one disk before moving to the next.</p>
                </section>
              )}
              {layoutsFor(level).length > 0 && (
                <section className="flex flex-col gap-2">
                  <h3 className="text-[12.5px] font-semibold">{level === "raid10" ? "Mirror layout" : "Parity layout"}</h3>
                  <select
                    aria-label={level === "raid10" ? "Mirror layout" : "Parity layout"}
                    value={layout ?? ""}
                    onChange={(e) => setLayout(e.target.value)}
                    className="h-8 rounded-[7px] border border-line-strong bg-surface px-2 text-[12.5px] outline-none focus:border-accent focus:ring-2 focus:ring-accent/20"
                  >
                    {layoutsFor(level).map((l) => (
                      <option key={l.value} value={l.value}>
                        {l.label}
                      </option>
                    ))}
                  </select>
                  <p className="text-[11.5px] leading-snug text-subtle">{level === "raid10" ? "How the copies are arranged across disks." : "How parity rotates across the disks."}</p>
                </section>
              )}
            </div>

            <section className="flex flex-col gap-2">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[12.5px] font-semibold">Disks, in order</h3>
                <span className="text-[11.5px] text-subtle">
                  {members.length} {members.length === 1 ? "disk" : "disks"}
                  {missing > 0 && ` · ${missing} missing`}
                </span>
              </div>
              {members.length > 0 && (
                <ol className="flex flex-col overflow-hidden rounded-[9px] border border-line">
                  {members.map((id, i) => {
                    const s = id ? byId.get(id) : null;
                    return (
                      <li key={`${id ?? "missing"}-${i}`} className="flex items-center gap-2.5 border-b border-line py-1.5 pr-1.5 pl-3 last:border-b-0">
                        <span className="w-12 shrink-0 text-[11.5px] font-medium text-subtle">Disk {i + 1}</span>
                        {id === null ? (
                          <span className="min-w-0 flex-1 truncate rounded-[6px] border border-dashed border-line-strong px-2 py-1 text-[12px] text-muted">Missing disk (rebuilt from parity)</span>
                        ) : (
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[12.5px]">{s?.label ?? id}</span>
                            {s && <span className="block truncate font-mono text-[10.5px] text-subtle">{s.sub}</span>}
                          </span>
                        )}
                        {s && <span className="hidden font-mono text-[11px] text-subtle sm:inline">{formatBytes(s.size)}</span>}
                        <IconButton label="Move up" size="sm" disabled={i === 0} onClick={() => move(i, -1)}>
                          <ArrowUp size={13} />
                        </IconButton>
                        <IconButton label="Move down" size="sm" disabled={i === members.length - 1} onClick={() => move(i, 1)}>
                          <ArrowDown size={13} />
                        </IconButton>
                        <IconButton label="Remove" size="sm" onClick={() => setMembers((m) => m.filter((_, j) => j !== i))}>
                          <X size={13} />
                        </IconButton>
                      </li>
                    );
                  })}
                </ol>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label="Add a disk"
                  value=""
                  disabled={unused.length === 0}
                  onChange={(e) => e.target.value && setMembers((m) => [...m, e.target.value])}
                  className="h-8 min-w-0 max-w-full flex-1 rounded-[7px] border border-line-strong bg-surface px-2 text-[12.5px] text-muted outline-none focus:border-accent focus:ring-2 focus:ring-accent/20 disabled:opacity-50 sm:max-w-[320px]"
                >
                  <option value="">Add a disk…</option>
                  {unused.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.nested ? "  " : ""}
                      {s.label} ({formatBytes(s.size)})
                    </option>
                  ))}
                </select>
                {allowsMissing && (
                  <Button size="sm" variant="ghost" icon={<Plus size={13} />} onClick={() => setMembers((m) => [...m, null])}>
                    Missing disk
                  </Button>
                )}
              </div>
              <p className="text-[11.5px] leading-snug text-subtle">
                Order matters: put the disks in their original slot order. If the scan shows scrambled files, try another order or chunk size; nothing on the disks is changed.
              </p>
              {members.length > 0 && manualProblem && <p className="text-[12px] text-partial">{manualProblem}</p>}
            </section>

            <label className="flex flex-col gap-1.5">
              <span className="text-[12.5px] font-semibold">Name (optional)</span>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={`${levelInfo.label} array`}
                className="h-8 rounded-[7px] border border-line-strong bg-surface px-2.5 text-[12.5px] outline-none placeholder:text-subtle focus:border-accent focus:ring-2 focus:ring-accent/20"
              />
            </label>
          </>
        )}
      </div>
    </Modal>
  );
}

function CandidateRow({ c, checked, onChange }: { c: RaidCandidateInfo; checked: boolean; onChange: (v: boolean) => void }) {
  const info = VIRTUAL_KIND[c.kind];
  const degraded = c.warnings.some((w) => /missing|degraded|absent/i.test(w));
  const ready = c.available && !c.deviceId;
  return (
    <div className={cx("flex items-start gap-3 border-b border-line px-3 py-2.5 last:border-b-0", !ready && "opacity-80")}>
      <div className="pt-0.5">
        <Checkbox checked={checked} disabled={!ready} onChange={onChange} label={c.name} />
      </div>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="truncate text-[13px] font-medium">{c.name}</span>
          {c.fs !== "unknown" && <FsPill fs={c.fs} />}
          {c.size != null && <span className="font-mono text-[11.5px] text-muted">{formatBytes(c.size)}</span>}
          {c.deviceId ? (
            <Tag tone="accent">Already assembled</Tag>
          ) : !c.available ? (
            <Tag tone="caution">Can't assemble</Tag>
          ) : degraded ? (
            <Tag tone="caution" icon={<AlertTriangle size={10.5} />}>
              Degraded
            </Tag>
          ) : (
            <span className="inline-flex h-5 items-center gap-1 rounded-[5px] bg-intact-soft px-1.5 text-[11px] font-medium text-intact">
              <CheckCircle2 size={10.5} /> Complete
            </span>
          )}
        </div>
        <div className="mt-0.5 text-[11.5px] text-muted">
          {info.label} · {c.members.length} {c.members.length === 1 ? "member" : "members"} found
        </div>
        <div className="text-[11.5px] text-subtle">{info.about}</div>
        {c.members.length > 0 && (
          <ul className="mt-1.5 flex flex-col gap-0.5">
            {c.members.map((m) => (
              <li key={m.id} className="truncate font-mono text-[10.5px] text-subtle">
                {m.label} · {formatBytes(m.size)}
                {m.detail ? ` · ${m.detail}` : ""}
              </li>
            ))}
          </ul>
        )}
        {(c.error || c.warnings.length > 0) && (
          <div className="mt-1.5 flex flex-col gap-0.5">
            {c.error && <span className="text-[11.5px] text-overwritten">{c.error}</span>}
            {c.warnings.map((w) => (
              <span key={w} className="text-[11.5px] text-partial">
                {w}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
