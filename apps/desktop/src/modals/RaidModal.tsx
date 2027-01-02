import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, ArrowDown, ArrowUp, Boxes, CheckCircle2, HardDrive, Info, OctagonAlert, Plus, SearchCheck, Sparkles, X } from "lucide-react";
import { bridge, type DetectedRaidCandidate, type DeviceInfo, type RaidCandidateInfo, type RaidLevel, type VirtualKind } from "@/api/bridge";
import { Button, Callout, Checkbox, FsPill, IconButton, Modal, Segmented, Spinner, Tag, cx } from "@/components/ui";
import i18n from "@/i18n";
import { formatBytes, isolateLtr } from "@/lib/format";
import { useApp } from "@/state/store";

/** i18n keys for the plain-language name and description of each kind of multi-disk volume. */
const VIRTUAL_KIND_KEYS: Record<VirtualKind, { label: string; about: string }> = {
  md: { label: "raid.kindMd", about: "raid.kindMdAbout" },
  lvm: { label: "raid.kindLvm", about: "raid.kindLvmAbout" },
  appleRaid: { label: "raid.kindAppleRaid", about: "raid.kindAppleRaidAbout" },
  coreStorage: { label: "raid.kindCoreStorage", about: "raid.kindCoreStorageAbout" },
  ldm: { label: "raid.kindLdm", about: "raid.kindLdmAbout" },
  storageSpaces: { label: "raid.kindStorageSpaces", about: "raid.kindStorageSpacesAbout" },
  manualRaid: { label: "raid.kindManualRaid", about: "raid.kindManualRaidAbout" },
  btrfsPool: { label: "raid.kindBtrfsPool", about: "raid.kindBtrfsPoolAbout" },
  zfsPool: { label: "raid.kindZfsPool", about: "raid.kindZfsPoolAbout" },
};

/** Plain-language name and one-line description of a multi-disk volume kind. */
export function virtualKindInfo(kind: VirtualKind): { label: string; about: string } {
  const keys = VIRTUAL_KIND_KEYS[kind];
  if (!keys) return { label: kind, about: "" };
  return { label: i18n.t(keys.label), about: i18n.t(keys.about) };
}

/** Pools (ZFS, Btrfs) whose members are read through their own metadata, not a RAID layout. */
const isPool = (kind: VirtualKind) => kind === "zfsPool" || kind === "btrfsPool";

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
const CHUNKS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "4", label: "4 KiB" },
  { value: "8", label: "8 KiB" },
  { value: "16", label: "16 KiB" },
  { value: "32", label: "32 KiB" },
  { value: "64", label: "64 KiB" },
  { value: "128", label: "128 KiB" },
  { value: "256", label: "256 KiB" },
  { value: "512", label: "512 KiB" },
  { value: "1024", label: "1 MiB" },
  { value: "2048", label: "2 MiB" },
];

export function formatChunkLabel(kib: number): string {
  return kib >= 1024 && kib % 1024 === 0 ? `${kib / 1024} MiB` : `${kib} KiB`;
}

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

export const layoutsFor = (level: ManualLevel) => (level === "raid4" ? RAID4_LAYOUTS : level === "raid5" || level === "raid6" ? PARITY_LAYOUTS : level === "raid10" ? RAID10_LAYOUTS : []);
export const defaultLayout = (level: ManualLevel) => (level === "raid4" ? "parity-last" : level === "raid10" ? "n2" : level === "raid5" || level === "raid6" ? "left-symmetric" : null);
export const tolerated = (level: ManualLevel, n: number) => (level === "raid1" ? n - 1 : level === "raid4" || level === "raid5" || level === "raid10" ? 1 : level === "raid6" ? 2 : 0);

export interface Source {
  id: string;
  label: string;
  sub: string;
  size: number;
  nested: boolean;
}

/** Whole drives and their partitions, in drive order. Arrays can be built from either. */
export function sourcesOf(devices: DeviceInfo[]): Source[] {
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

export function validateManualRaid(level: ManualLevel, members: ReadonlyArray<string | null>): "minDisks" | "tooManyMissing" | "allMissing" | null {
  const levelInfo = LEVELS.find((l) => l.value === level)!;
  const missing = members.filter((m) => m === null).length;
  const maxMissing = tolerated(level, members.length);
  if (members.length < levelInfo.min) return "minDisks";
  if (missing > maxMissing) return "tooManyMissing";
  if (missing === members.length) return "allMissing";
  return null;
}

/**
 * Assembles software RAID sets and volume groups from their member drives,
 * read-only, so the combined volume can be scanned like a normal drive.
 */
export function RaidModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const devices = useApp((s) => s.devices);
  const refreshDevices = useApp((s) => s.refreshDevices);
  const toast = useApp((s) => s.toast);
  const sources = useMemo(() => sourcesOf(devices), [devices]);
  const byId = useMemo(() => new Map(sources.map((s) => [s.id, s])), [sources]);

  const [tab, setTab] = useState<Tab>("auto");
  const [busy, setBusy] = useState<"probe" | "assemble" | "detect" | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Auto-detect
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [candidates, setCandidates] = useState<RaidCandidateInfo[] | null>(null);
  const [chosen, setChosen] = useState<Set<string>>(new Set());

  // Manual
  const [level, setLevel] = useState<ManualLevel>("raid5");
  const [chunk, setChunk] = useState<string>("512");
  const [layout, setLayout] = useState<string | null>(defaultLayout("raid5"));
  const [members, setMembers] = useState<Array<string | null>>([]);
  const [dataOffset, setDataOffset] = useState<number | null>(null);
  const [detectedLayouts, setDetectedLayouts] = useState<DetectedRaidCandidate[] | null>(null);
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
    setDataOffset(null);
    setDetectedLayouts(null);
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
    toast(created.length ? t("raid.assembledToast", { names }) : t("raid.nothingToAssemble"), created.length ? "success" : "neutral");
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
  const manualReason = validateManualRaid(level, members);
  const manualProblem =
    manualReason === "minDisks"
      ? t("raid.levelNeedMin", { level: levelInfo.label, min: levelInfo.min })
      : manualReason === "tooManyMissing"
        ? t("raid.levelMaxMissing", { level: levelInfo.label, disks: t("common.diskCount", { count: maxMissing }) })
        : manualReason === "allMissing"
          ? t("raid.addAtLeastOneDisk")
          : null;

  const applyDetected = (c: DetectedRaidCandidate, inputIds: string[]) => {
    const nextLevel: ManualLevel = c.level === "linear" ? "raid0" : c.level;
    setLevel(nextLevel);
    const kib = Math.round((c.chunkSize || 512 * KiB) / KiB);
    setChunk(kib > 0 ? String(kib) : "512");
    const validLayouts = layoutsFor(nextLevel);
    setLayout(c.layout && validLayouts.some((l) => l.value === c.layout) ? c.layout : defaultLayout(nextLevel));
    setDataOffset(c.dataOffset > 0 ? c.dataOffset : null);
    if (c.memberOrder && c.memberOrder.length > 0) {
      setMembers(c.memberOrder);
    } else if (c.diskOrder && c.diskOrder.length > 0) {
      setMembers(c.diskOrder.map((idx) => inputIds[idx] ?? null));
    }
  };

  const detectLayout = async (overrideIds?: string[]) => {
    const realIds = (overrideIds ?? members.filter((m): m is string => m !== null));
    if (realIds.length < 2 || busy) return;
    const seq = openSeq.current;
    setBusy("detect");
    setError(null);
    setDetectedLayouts(null);
    try {
      const found = await bridge().detectRaidParameters(realIds, 5);
      if (seq !== openSeq.current) return;
      setDetectedLayouts(found);
      if (found.length > 0) {
        applyDetected(found[0]!, realIds);
        toast(t("raid.layoutDetectedToast", { summary: found[0]!.summary }), "success");
      } else {
        toast(t("raid.noLayoutDetected"), "neutral");
      }
    } catch (err) {
      if (seq !== openSeq.current) return;
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (seq === openSeq.current) setBusy(null);
    }
  };

  const assembleManual = async () => {
    if (manualProblem || busy) return;
    setBusy("assemble");
    setError(null);
    try {
      const created = await bridge().assembleVirtualArray({
        manual: {
          level,
          chunkSize: level === "raid1" ? null : Number(chunk) * KiB,
          layout: layoutsFor(level).length ? layout : null,
          memberOrder: members,
          dataOffset: dataOffset ?? null,
        },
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
  const chunkOptions = useMemo(() => {
    if (CHUNKS.some((c) => c.value === chunk)) return CHUNKS;
    const kib = Number(chunk);
    if (!Number.isFinite(kib) || kib <= 0) return CHUNKS;
    return [...CHUNKS, { value: chunk, label: formatChunkLabel(kib) }].sort((a, b) => Number(a.value) - Number(b.value));
  }, [chunk]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      dismissable={busy !== "assemble"}
      width={620}
      icon={<Boxes size={16} className="text-accent" />}
      title={t("raid.title")}
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy === "assemble"}>
            {t("common.cancel")}
          </Button>
          {tab === "auto" ? (
            candidates && candidates.length > 0 ? (
              <Button variant="primary" disabled={chosen.size === 0 || !!busy} onClick={() => void assembleAuto()} icon={busy === "assemble" ? <Spinner size={13} /> : undefined}>
                {t("raid.assembleAndMount")}
              </Button>
            ) : (
              <Button variant="primary" disabled={picked.size === 0 || !!busy} onClick={() => void probe()} icon={busy === "probe" ? <Spinner size={13} /> : <SearchCheck size={14} />}>
                {t("raid.probeMembers")}
              </Button>
            )
          ) : (
            <Button variant="primary" disabled={!!manualProblem || !!busy} onClick={() => void assembleManual()} icon={busy === "assemble" ? <Spinner size={13} /> : undefined}>
              {t("raid.assembleVirtualArray")}
            </Button>
          )}
        </>
      }
    >
      <div className="flex flex-col gap-4">
        <p className="text-[12.5px] text-muted">{t("raid.intro")}</p>
        <Segmented
          label={t("raid.assemblyMode")}
          value={tab}
          onChange={(nextTab) => {
            setTab(nextTab);
            setError(null);
          }}
          options={[
            { value: "auto", label: t("raid.autoDetect") },
            { value: "manual", label: t("raid.manualRaid"), title: t("raid.manualTooltip") },
          ]}
        />

        {error && (
          <Callout tone="danger" icon={<OctagonAlert size={16} />} title={t("raid.couldNotAssemble")}>
            {error}
          </Callout>
        )}

        {tab === "auto" ? (
          <>
            <section className="flex flex-col gap-2">
              <div className="flex items-baseline justify-between gap-2">
                <h3 className="text-[12.5px] font-semibold">{t("raid.memberDrives")}</h3>
                <span className="text-[11.5px] text-subtle">{picked.size ? t("raid.selectedCount", { count: picked.size }) : t("raid.pickEveryDrive")}</span>
              </div>
              <div className="scroll-quiet flex max-h-[240px] flex-col overflow-y-auto rounded-[9px] border border-line">
                {sources.length === 0 && <p className="px-3 py-3 text-[12.5px] text-muted">{t("partitions.noDrivesConnected")}</p>}
                {sources.map((s) => (
                  <label key={s.id} className={cx("flex cursor-default items-center gap-3 border-b border-line py-2 pe-3 last:border-b-0 hover:bg-hover", s.nested ? "ps-9" : "ps-3", picked.has(s.id) && "bg-accent-soft/60")}>
                    <Checkbox checked={picked.has(s.id)} onChange={(v) => togglePick(s.id, v)} label={s.label} />
                    {!s.nested && <HardDrive size={14} className="shrink-0 text-subtle" />}
                    <span className="min-w-0 flex-1">
                      <span className={cx("block truncate text-[12.5px]", !s.nested && "font-medium")}>{s.label}</span>
                      <span className="block truncate font-mono text-[10.5px] text-subtle" dir="ltr">
                        {s.sub}
                      </span>
                    </span>
                    <span className="font-mono text-[11px] text-subtle" dir="ltr">
                      {formatBytes(s.size)}
                    </span>
                  </label>
                ))}
              </div>
            </section>

            {candidates && candidates.length === 0 && (
              <Callout
                tone="info"
                icon={<Info size={15} />}
                title={t("raid.noInfoTitle")}
                action={
                  picked.size >= 2 ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      icon={busy === "detect" ? <Spinner size={12} /> : <Sparkles size={13} />}
                      disabled={!!busy}
                      onClick={() => {
                        const ids = [...picked];
                        setMembers(ids);
                        setTab("manual");
                        void detectLayout(ids);
                      }}
                    >
                      {t("raid.autoDetectLayout")}
                    </Button>
                  ) : undefined
                }
              >
                {t("raid.noInfoBody")}{" "}
                <button
                  type="button"
                  className="font-medium text-accent hover:underline"
                  onClick={() => {
                    if (members.length === 0 && picked.size > 0) setMembers([...picked]);
                    setTab("manual");
                  }}
                >
                  {t("raid.manualRaid")}
                </button>
              </Callout>
            )}

            {candidates && candidates.length > 0 && (
              <section className="flex flex-col gap-2">
                <h3 className="text-[12.5px] font-semibold">{t("raid.found")}</h3>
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
              <h3 className="text-[12.5px] font-semibold">{t("raid.raidLevel")}</h3>
              <div className="overflow-x-auto">
                <Segmented
                  label={t("raid.raidLevel")}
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
                  <h3 className="text-[12.5px] font-semibold">{t("raid.chunkSize")}</h3>
                  <select
                    aria-label={t("raid.chunkSize")}
                    value={chunk}
                    onChange={(e) => setChunk(e.target.value)}
                    className="h-8 rounded-[7px] border border-line-strong bg-surface px-2 text-[12.5px] outline-none focus:border-accent focus:ring-2 focus:ring-accent/20"
                  >
                    {chunkOptions.map((c) => (
                      <option key={c.value} value={c.value}>
                        {c.value === "512" ? t("raid.linuxDefault", { label: c.label }) : c.label}
                      </option>
                    ))}
                  </select>
                  <p className="text-[11.5px] leading-snug text-subtle">{t("raid.chunkSizeDesc")}</p>
                </section>
              )}
              {layoutsFor(level).length > 0 && (
                <section className="flex flex-col gap-2">
                  <h3 className="text-[12.5px] font-semibold">{level === "raid10" ? t("raid.mirrorLayout") : t("raid.parityLayout")}</h3>
                  <select
                    aria-label={level === "raid10" ? t("raid.mirrorLayout") : t("raid.parityLayout")}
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
                  <p className="text-[11.5px] leading-snug text-subtle">{level === "raid10" ? t("raid.mirrorLayoutDesc") : t("raid.parityLayoutDesc")}</p>
                </section>
              )}
            </div>

            <section className="flex flex-col gap-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-[12.5px] font-semibold">{t("raid.disksInOrder")}</h3>
                <div className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={members.filter((m) => m !== null).length < 2 || !!busy}
                    icon={busy === "detect" ? <Spinner size={12} /> : <Sparkles size={13} />}
                    title={t("raid.autoDetectLayoutTooltip")}
                    onClick={() => void detectLayout()}
                  >
                    {busy === "detect" ? t("raid.detectingLayout") : t("raid.autoDetectLayout")}
                  </Button>
                  <span className="text-[11.5px] text-subtle">
                    {t("common.diskCount", { count: members.length })}
                    {missing > 0 && ` · ${t("raid.missingCount", { count: missing })}`}
                  </span>
                </div>
              </div>
              {detectedLayouts && detectedLayouts.length > 0 && (
                <div className="rounded-[9px] border border-line bg-sunken/50 p-2.5">
                  <div className="mb-1.5 flex items-center justify-between text-[11.5px] font-medium text-muted">
                    <span>{t("raid.detectedLayoutsHeading")}</span>
                    {dataOffset ? (
                      <span className="font-mono text-[11px] text-subtle" dir="ltr">
                        {t("raid.dataOffsetLabel", { offset: isolateLtr(formatBytes(dataOffset)) })}
                      </span>
                    ) : null}
                  </div>
                  <div className="flex flex-col gap-1">
                    {detectedLayouts.map((c, idx) => (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => applyDetected(c, members.filter((m): m is string => m !== null))}
                        className="flex items-center justify-between gap-2 rounded-[7px] border border-line bg-surface px-2.5 py-1.5 text-start text-[12px] transition-colors hover:border-accent/50 hover:bg-hover"
                      >
                        <span className="min-w-0 truncate font-medium text-fg">{c.summary}</span>
                        <span className="flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-subtle" dir="ltr">
                          {c.fsSignatureHits.length > 0 && <Tag tone="accent">{c.fsSignatureHits.join(", ")}</Tag>}
                          <span>{Math.round(c.confidence * 100)}%</span>
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
              {members.length > 0 && (
                <ol className="flex flex-col overflow-hidden rounded-[9px] border border-line">
                  {members.map((id, i) => {
                    const s = id ? byId.get(id) : null;
                    return (
                      <li key={`${id ?? "missing"}-${i}`} className="flex items-center gap-2.5 border-b border-line py-1.5 pe-1.5 ps-3 last:border-b-0">
                        <span className="w-12 shrink-0 text-[11.5px] font-medium text-subtle">{t("raid.diskSlot", { index: i + 1 })}</span>
                        {id === null ? (
                          <span className="min-w-0 flex-1 truncate rounded-[6px] border border-dashed border-line-strong px-2 py-1 text-[12px] text-muted">{t("raid.missingDiskLabel")}</span>
                        ) : (
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-[12.5px]">{s?.label ?? id}</span>
                            {s && (
                              <span className="block truncate font-mono text-[10.5px] text-subtle" dir="ltr">
                                {s.sub}
                              </span>
                            )}
                          </span>
                        )}
                        {s && (
                          <span className="hidden font-mono text-[11px] text-subtle sm:inline" dir="ltr">
                            {formatBytes(s.size)}
                          </span>
                        )}
                        <IconButton label={t("raid.moveUp")} size="sm" disabled={i === 0} onClick={() => move(i, -1)}>
                          <ArrowUp size={13} />
                        </IconButton>
                        <IconButton label={t("raid.moveDown")} size="sm" disabled={i === members.length - 1} onClick={() => move(i, 1)}>
                          <ArrowDown size={13} />
                        </IconButton>
                        <IconButton label={t("common.remove")} size="sm" onClick={() => setMembers((m) => m.filter((_, j) => j !== i))}>
                          <X size={13} />
                        </IconButton>
                      </li>
                    );
                  })}
                </ol>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <select
                  aria-label={t("raid.addDisk")}
                  value=""
                  disabled={unused.length === 0}
                  onChange={(e) => e.target.value && setMembers((m) => [...m, e.target.value])}
                  className="h-8 min-w-0 max-w-full flex-1 rounded-[7px] border border-line-strong bg-surface px-2 text-[12.5px] text-muted outline-none focus:border-accent focus:ring-2 focus:ring-accent/20 disabled:opacity-50 sm:max-w-[320px]"
                >
                  <option value="">{t("raid.addDisk")}</option>
                  {unused.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.nested ? "  " : ""}
                      {s.label} ({formatBytes(s.size)})
                    </option>
                  ))}
                </select>
                {allowsMissing && (
                  <Button size="sm" variant="ghost" icon={<Plus size={13} />} onClick={() => setMembers((m) => [...m, null])}>
                    {t("raid.missingDiskBtn")}
                  </Button>
                )}
              </div>
              <p className="text-[11.5px] leading-snug text-subtle">{t("raid.orderHint")}</p>
              {members.length > 0 && manualProblem && <p className="text-[12px] text-partial">{manualProblem}</p>}
            </section>

            <label className="flex flex-col gap-1.5">
              <span className="text-[12.5px] font-semibold">{t("raid.nameOptional")}</span>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={t("raid.arrayPlaceholder", { level: levelInfo.label })}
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
  const { t } = useTranslation();
  const info = virtualKindInfo(c.kind);
  const degraded = c.warnings.some((w) => /missing|degraded|absent|faulted|unavail/i.test(w));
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
          {c.size != null && (
            <span className="font-mono text-[11.5px] text-muted" dir="ltr">
              {formatBytes(c.size)}
            </span>
          )}
          {c.deviceId ? (
            <Tag tone="accent">{t("raid.alreadyAssembled")}</Tag>
          ) : !c.available ? (
            <Tag tone="caution">{t("raid.cannotAssemble")}</Tag>
          ) : degraded ? (
            <Tag tone="caution" icon={<AlertTriangle size={10.5} />}>
              {t("raid.degraded")}
            </Tag>
          ) : (
            <span className="inline-flex h-5 items-center gap-1 rounded-[5px] bg-intact-soft px-1.5 text-[11px] font-medium text-intact">
              <CheckCircle2 size={10.5} /> {t("raid.complete")}
            </span>
          )}
        </div>
        <div className="mt-0.5 text-[11.5px] text-muted">
          {info.label} · {t("raid.membersFound", { members: t("common.memberCount", { count: c.members.length }) })}
        </div>
        <div className="text-[11.5px] text-subtle">{info.about}</div>
        {isPool(c.kind) && (
          <div className="mt-1 flex items-start gap-1.5 text-[11.5px] leading-snug text-muted">
            <Info size={12} className="mt-px shrink-0 text-active" />
            <span>
              {c.kind === "zfsPool" ? t("raid.zfsPoolNote") : t("raid.btrfsPoolNote")}
              {degraded ? ` ${t("raid.poolDegradedNote")}` : ""}
            </span>
          </div>
        )}
        {c.members.length > 0 && (
          <ul className="mt-1.5 flex flex-col gap-0.5">
            {c.members.map((m) => (
              <li key={m.id} className="truncate font-mono text-[10.5px] text-subtle" dir="ltr">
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
