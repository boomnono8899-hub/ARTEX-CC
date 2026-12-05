import { lazy, Suspense, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Crosshair, Layers, RotateCcw, Server, Shield, Target } from 'lucide-react'
import { toast } from 'sonner'
import { Badge, severityVariant } from '../components/ui/badge'
import { Button } from '../components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '../components/ui/dialog'
import { Input } from '../components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/tabs'
import { Textarea } from '../components/ui/textarea'
import { StatusBadge } from '../components/StatusBadge'
import { WrapupControl } from '../components/WrapupControl'
import { SelectRoot, SelectTrigger, SelectContent, SelectItem, SelectValue } from '../components/ui/select'
import { addScope, approveScope, deleteScope, getScope, SCOPE_KINDS, type ScopeEntry } from '../lib/api/scope'
import { getActivity, getEngagement, getHints, reactivateHint } from '../lib/api'
import { timeAgo } from '../lib/format'
import type { GraphNode, Hint } from '../lib/types'
import { goalLabel } from '../lib/report'

const Findings = lazy(() => import('./Findings'))
const Assets = lazy(() => import('./Assets'))
const Coverage = lazy(() => import('./Coverage'))
const Activity = lazy(() => import('./Activity'))

interface TaskSummary {
  id: number
  title: string
  status: string
  created_at?: string
  stats: { findings: number; assets: number; coverage_pct: number }
}

async function getTasks(): Promise<TaskSummary[]> {
  const res = await fetch('/api/tasks')
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return res.json()
}

async function addHint(text: string) {
  const res = await fetch('/api/hints', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
}

function hintText(h: GraphNode): string {
  const loose = h as GraphNode & { label?: string; text?: string }
  return loose.label || loose.text || (h.payload?.text as string) || `Hint #${h.id}`
}

function StatCard({ icon: Icon, title, children }: { icon: typeof Server; title: string; children: React.ReactNode }) {
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <Icon className="h-4 w-4 text-muted-foreground" />
          <CardTitle>{title}</CardTitle>
        </div>
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  )
}

function OverviewTab({ task }: { task: TaskSummary | undefined }) {
  const engagement = useQuery({ queryKey: ['engagement'], queryFn: getEngagement, refetchInterval: 10_000 })
  const activity = useQuery({ queryKey: ['activity', 5], queryFn: () => getActivity({ limit: '5' }) })

  const e = engagement.data
  const counts: Record<string, number> = {}
  for (const f of e?.finding_list ?? []) {
    const sev = (f.severity as string) || 'info'
    counts[sev] = (counts[sev] || 0) + 1
  }
  const severities = ['critical', 'high', 'medium', 'low', 'info'].filter((s) => counts[s])
  const goals = e?.goals ?? []

  return (
    <div className="space-y-4">
      <Card>
        <CardContent>
          <div className="flex items-start gap-3">
            <Crosshair className="mt-1 h-6 w-6 shrink-0 text-emerald-500" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-semibold text-foreground">{task?.title || e?.goal || 'Engagement'}</h2>
                {task && <StatusBadge domain="task" value={task.status} dot />}
              </div>
              {e?.description && <p className="mt-1 text-sm text-muted-foreground">{e.description}</p>}
              {task?.created_at && (
                <p className="mt-1 text-xs text-muted-foreground">
                  Started {new Date(task.created_at).toLocaleString()}
                </p>
              )}
              <div className="mt-3">
                <WrapupControl />
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard icon={Shield} title="Findings">
          <div className="text-3xl font-bold text-foreground">{task?.stats.findings ?? 0}</div>
          {severities.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {severities.map((s) => (
                <Badge key={s} variant={severityVariant(s)}>
                  {counts[s]} {s}
                </Badge>
              ))}
            </div>
          )}
        </StatCard>
        <StatCard icon={Server} title="Assets">
          <div className="text-3xl font-bold text-foreground">{task?.stats.assets ?? 0}</div>
        </StatCard>
        <StatCard icon={Layers} title="Coverage">
          <div className="text-3xl font-bold text-foreground">{task?.stats.coverage_pct ?? 0}%</div>
          <div className="mt-2 h-2 overflow-hidden rounded-full bg-muted">
            <div className="h-full bg-emerald-500" style={{ width: `${task?.stats.coverage_pct ?? 0}%` }} />
          </div>
        </StatCard>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Target className="h-4 w-4 text-muted-foreground" />
              <CardTitle>Goals</CardTitle>
            </div>
          </CardHeader>
          <CardContent>
            {goals.length === 0 ? (
              <p className="text-sm text-muted-foreground">No goals recorded.</p>
            ) : (
              <div className="space-y-2">
                {goals.map((g) => (
                  <div key={g.id} className="flex items-start gap-3">
                    <p className="min-w-0 flex-1 text-sm text-foreground">
                      {goalLabel(g)}
                    </p>
                    <StatusBadge domain="goal" value={g.state} dot />
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>Recent Activity</CardTitle>
              <Link to="/activity" className="text-xs text-muted-foreground hover:text-foreground">
                View all
              </Link>
            </div>
          </CardHeader>
          <CardContent>
            {(activity.data ?? []).length === 0 ? (
              <p className="text-sm text-muted-foreground">No recent activity.</p>
            ) : (
              <ul className="space-y-1.5">
                {activity.data!.map((a) => (
                  <li key={a.id} className="flex items-baseline gap-2 text-sm">
                    <span className="shrink-0 text-xs font-medium text-foreground">{a.tool}</span>
                    <span className="truncate text-muted-foreground">{a.summary}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

function ReactivateHintDialog({ hint, onOpenChange }: { hint: Hint | null; onOpenChange: (open: boolean) => void }) {
  const qc = useQueryClient()
  const [reason, setReason] = useState('')
  const reactivate = useMutation({
    mutationFn: ({ id, r }: { id: number; r: string }) => reactivateHint(id, r),
    onSuccess: (_, { id }) => {
      for (const key of ['hints', 'engagement', 'graph']) qc.invalidateQueries({ queryKey: [key] })
      toast.success(`Hint #${id} is active again`)
      setReason('')
      onOpenChange(false)
    },
    onError: (err: Error) => toast.error(`Failed to reactivate: ${err.message}`),
  })

  return (
    <Dialog open={hint !== null} onOpenChange={onOpenChange}>
      <DialogContent>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (hint) reactivate.mutate({ id: hint.id, r: reason.trim() })
          }}
        >
          <DialogHeader>
            <DialogTitle>Reactivate hint #{hint?.id}?</DialogTitle>
            <DialogDescription>
              The hint goes back into graph_overview for agents to act on, with no expiry. Who consumed it moves into its history.
            </DialogDescription>
          </DialogHeader>
          <Textarea
            autoFocus
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Why it still applies (optional)"
            aria-label="Reason"
          />
          <DialogFooter>
            <Button type="submit" disabled={reactivate.isPending}>
              Reactivate
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function HintStatus({ hint }: { hint: Hint }) {
  const p = hint.payload ?? {}
  if (hint.state === 'consumed') {
    return (
      <p className="text-xs text-muted-foreground">
        Consumed by <span className="font-mono">{String(p.consumed_by ?? 'unknown')}</span>
        {typeof p.consumed_at === 'string' && <span title={p.consumed_at}> {timeAgo(p.consumed_at)}</span>}
        {typeof p.consume_note === 'string' && p.consume_note && <>: {p.consume_note}</>}
      </p>
    )
  }
  if (typeof p.expires_at === 'string') {
    return (
      <p className="text-xs text-muted-foreground" title={p.expires_at}>
        {hint.expired ? 'Expired' : 'Expires'} {new Date(p.expires_at).toLocaleString()}
      </p>
    )
  }
  return null
}

export function HintsTab() {
  const qc = useQueryClient()
  const [text, setText] = useState('')
  const [reactivating, setReactivating] = useState<Hint | null>(null)
  const hintsQuery = useQuery({ queryKey: ['hints'], queryFn: getHints, refetchInterval: 10_000 })
  const add = useMutation({
    mutationFn: addHint,
    onSuccess: () => {
      setText('')
      for (const key of ['hints', 'engagement']) qc.invalidateQueries({ queryKey: [key] })
      toast.success('Hint added')
    },
    onError: (err: Error) => toast.error(`Failed to add hint: ${err.message}`),
  })
  const allHints = hintsQuery.data ?? []
  const hints = allHints.filter((h) => h.origin === 'web-ui')
  const agentHints = allHints.filter((h) => h.origin !== 'web-ui')
  const hintRow = (h: Hint) => {
    const expired = h.state === 'active' && !!h.expired
    return (
      <li key={h.id} className="flex items-start justify-between gap-3 py-2 text-sm">
        <div className="min-w-0 space-y-0.5">
          <p className={h.state === 'active' && !expired ? 'text-foreground' : 'text-muted-foreground'}>{hintText(h)}</p>
          {h.origin && h.origin !== 'web-ui' && <p className="font-mono text-xs text-muted-foreground">{h.origin}</p>}
          <HintStatus hint={h} />
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <StatusBadge domain="node" value={expired ? 'expired' : h.state} dot />
          {(h.state === 'consumed' || expired) && (
            <Button variant="outline" size="sm" onClick={() => setReactivating(h)}>
              <RotateCcw />
              Reactivate
            </Button>
          )}
        </div>
      </li>
    )
  }

  return (
    <div className="space-y-4">
      <form
        className="flex gap-2"
        onSubmit={(ev) => {
          ev.preventDefault()
          const t = text.trim()
          if (t) add.mutate(t)
        }}
      >
        <Input value={text} onChange={(ev) => setText(ev.target.value)} placeholder="Add a hint for the agent" />
        <Button type="submit" disabled={add.isPending || !text.trim()}>
          Add
        </Button>
      </form>
      <Card>
        <CardContent>
          {hints.length === 0 ? (
            <p className="text-sm text-muted-foreground">No hints yet.</p>
          ) : (
            <ul className="divide-y divide-border">
              {hints.map(hintRow)}
            </ul>
          )}
        </CardContent>
      </Card>
      {agentHints.length > 0 && (
        <Card>
          <CardContent className="space-y-2">
            <p className="text-sm text-muted-foreground">Added by agents. Planners treat these as suggestions, not operator direction.</p>
            <ul className="divide-y divide-border">{agentHints.map(hintRow)}</ul>
          </CardContent>
        </Card>
      )}
      <ReactivateHintDialog key={reactivating?.id} hint={reactivating} onOpenChange={(open) => !open && setReactivating(null)} />
    </div>
  )
}

export function ScopeTab() {
  const qc = useQueryClient()
  const scope = useQuery({ queryKey: ['scope'], queryFn: getScope, refetchInterval: 10_000 })
  const [kind, setKind] = useState<string>('root_domain')
  const [value, setValue] = useState('')
  const [reason, setReason] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['scope'] })
  const add = useMutation({
    mutationFn: addScope,
    onSuccess: () => {
      setValue('')
      setReason('')
      refresh()
      toast.success('Scope entry added')
    },
    onError: (err: Error) => toast.error(`Failed to add scope entry: ${err.message}`),
  })
  const approve = useMutation({
    mutationFn: approveScope,
    onSuccess: refresh,
    onError: (err: Error) => toast.error(`Failed to approve: ${err.message}`),
  })
  const remove = useMutation({
    mutationFn: deleteScope,
    onSuccess: refresh,
    onError: (err: Error) => toast.error(`Failed to remove: ${err.message}`),
  })
  const entries = scope.data ?? []
  const pending = entries.filter((e) => e.pending)
  const enforced = entries.filter((e) => !e.pending)
  const ignored = enforced.filter((e) => e.ignored).length
  const busy = approve.isPending || remove.isPending

  const row = (e: ScopeEntry) => (
    <li key={`${e.table}-${e.id}`} className="flex flex-wrap items-start justify-between gap-3 py-2 text-sm">
      <div className="min-w-0">
        <span className="font-mono text-foreground">{e.value}</span>{' '}
        <span className="text-xs text-muted-foreground">
          {e.kind}
          {e.table === 'company' && e.company ? ` of ${e.company}` : ''}
          {e.source ? `, ${e.source}` : ''}
        </span>
        {e.auto_approved && (
          <Badge variant="medium" className="ml-2" title="Added by an agent and enforced without your approval (agent scope auto-approve)">
            auto-approved
          </Badge>
        )}
        {e.ignored && (
          <Badge variant="critical" className="ml-2" title="Scope checks skip this entry because it is too broad">
            ignored
          </Badge>
        )}
        {e.reason && <p className="text-xs text-muted-foreground">{e.reason}</p>}
        {e.ignored && <p className="text-xs text-rose-500">Ignored by scope checks: {e.ignored}</p>}
      </div>
      <div className="flex shrink-0 gap-2">
        {e.pending && (
          <Button size="xs" disabled={busy} onClick={() => approve.mutate(e)}>
            Approve
          </Button>
        )}
        <Button size="xs" variant={e.pending ? 'destructive' : 'outline'} disabled={busy} onClick={() => remove.mutate(e)}>
          {e.pending ? 'Decline' : 'Remove'}
        </Button>
      </div>
    </li>
  )

  return (
    <div className="space-y-4">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(ev) => {
          ev.preventDefault()
          const v = value.trim()
          if (v) add.mutate({ kind, value: v, reason: reason.trim() })
        }}
      >
        <SelectRoot value={kind} onValueChange={(v) => setKind(v as string)}>
          <SelectTrigger className="w-36" aria-label="Kind">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {SCOPE_KINDS.map((k) => (
              <SelectItem key={k} value={k}>
                {k}
              </SelectItem>
            ))}
          </SelectContent>
        </SelectRoot>
        <Input className="min-w-40 flex-1" value={value} onChange={(ev) => setValue(ev.target.value)} placeholder="example.com, 10.0.0.0/24 or company name" />
        <Input className="min-w-40 flex-1" value={reason} onChange={(ev) => setReason(ev.target.value)} placeholder="Reason (optional)" />
        <Button type="submit" disabled={add.isPending || !value.trim()}>
          Add
        </Button>
      </form>
      {pending.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Pending approval</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <p className="text-sm text-muted-foreground">Proposed by agents. Not enforced until approved.</p>
            <ul className="divide-y divide-border">{pending.map(row)}</ul>
          </CardContent>
        </Card>
      )}
      <Card>
        <CardContent>
          {enforced.length === 0 ? (
            <p className="text-sm text-muted-foreground">No scope entries. Every target is allowed until the first host entry is added.</p>
          ) : (
            <>
              {ignored > 0 && (
                <p className="text-sm text-rose-500">
                  {ignored === 1 ? '1 entry is' : `${ignored} entries are`} too broad to enforce and ignored by scope checks. Remove{' '}
                  {ignored === 1 ? 'it' : 'them'} or replace {ignored === 1 ? 'it' : 'them'} with narrower entries.
                </p>
              )}
              <ul className="divide-y divide-border">{enforced.map(row)}</ul>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

function TabFallback() {
  return <div className="h-48 animate-pulse rounded-lg bg-muted" />
}

export default function Tasks() {
  const tasks = useQuery({ queryKey: ['tasks'], queryFn: getTasks, refetchInterval: 10_000 })
  const task = tasks.data?.[0]

  return (
    <div className="space-y-4 p-3 md:p-6">
      <h1 className="text-lg font-semibold text-foreground md:text-2xl">Tasks</h1>

      {tasks.isError && (
        <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 dark:border-rose-800/50 dark:bg-rose-900/20">
          <p className="text-sm text-rose-600 dark:text-rose-400">
            Failed to load task: {(tasks.error as Error).message}
          </p>
        </div>
      )}

      <Tabs defaultValue="overview">
        <div className="overflow-x-auto">
          <TabsList>
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="assets">Assets</TabsTrigger>
            <TabsTrigger value="coverage">Coverage</TabsTrigger>
            <TabsTrigger value="activity">Activity</TabsTrigger>
            <TabsTrigger value="hints">Hints</TabsTrigger>
            <TabsTrigger value="scope">Scope</TabsTrigger>
          </TabsList>
        </div>
        <TabsContent value="overview">
          <OverviewTab task={task} />
        </TabsContent>
        <TabsContent value="findings">
          <Suspense fallback={<TabFallback />}>
            <Findings />
          </Suspense>
        </TabsContent>
        <TabsContent value="assets">
          <Suspense fallback={<TabFallback />}>
            <Assets />
          </Suspense>
        </TabsContent>
        <TabsContent value="coverage">
          <Suspense fallback={<TabFallback />}>
            <Coverage />
          </Suspense>
        </TabsContent>
        <TabsContent value="activity">
          <Suspense fallback={<TabFallback />}>
            <Activity />
          </Suspense>
        </TabsContent>
        <TabsContent value="hints">
          <HintsTab />
        </TabsContent>
        <TabsContent value="scope">
          <ScopeTab />
        </TabsContent>
      </Tabs>
    </div>
  )
}
