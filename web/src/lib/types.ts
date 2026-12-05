export interface EngagementData {
  task_id: number
  exploration_id: number
  description: string
  goal: string
  goals: EngagementGoal[]
  open_intents: IntentSummary[]
  running_intents: IntentSummary[]
  recent_done_intents: GraphNode[]
  done_intents_total: number
  frontier_open: number
  findings_total: number
  findings_dismissed: number
  findings_merged: number
  facts: number
  finding_list: Record<string, unknown>[]
  recent_facts: GraphNode[]
  coverage: Record<string, unknown>
  task_credentials: Record<string, unknown>[]
  hints: Hint[]
  hints_active?: number
  agent_hints?: Hint[]
  agent_hints_active?: number
  unrestored_target_changes?: UnrestoredChange[]
  unowned_target_changes?: UnownedWarning
  stats?: {
    nodes: number
    findings: number
    intents_running: number
    intents_done: number
    intents_total: number
  }
}

export interface UnrestoredChange {
  id: number
  target: string
  resource: string
  kind: string
  intent_id?: number
  unowned?: string
  unowned_since?: string
}

export interface UnownedWarning {
  count: number
  change_ids: number[]
  over_threshold?: number[]
  threshold_minutes: number
  oldest_unowned_since?: string
}

// Payloads of the operator alert SSE events.
export interface ClaimsReleasedAlert {
  holder: string
  count: number
  reason: 'exited' | 'stuck' | 'session_ended' | string
  conversation_id?: string
}

export interface ChangeUnownedAlert {
  change_id: number
  target: string
  resource: string
  intent_id?: number
  unowned: string
  unowned_since: string
  threshold_minutes: number
}

export interface IntentSummary {
  id: number
  state: string
  summary?: string
  label?: string
  text?: string
  claimed_by?: string
  claim_expires_at?: string
  claim_expired?: boolean
  previous_owner?: string
}

// EngagementGoal is a goal as /api/engagement lists it: the node's payload
// fields are flattened next to its id and state.
export interface EngagementGoal {
  id: number
  state: string
  text?: string
  vulnclass?: string
}

export interface GraphNode {
  id: number
  kind: 'goal' | 'hint' | 'intent' | 'fact' | 'finding'
  state: string
  payload: Record<string, unknown>
  origin?: string
}

// Hint is a hint node; GET /api/hints sets expired from the server clock.
export interface Hint extends GraphNode {
  expired?: boolean
}

export interface GraphEdge {
  from: number
  rel: 'spawns' | 'derived_from' | 'yields' | 'proves'
  to: number
}

export interface ReopenResult {
  id: number
  kind: string
  reopened_goals?: number[]
  superseded?: number[]
}

export interface GraphData {
  nodes: GraphNode[]
  edges: GraphEdge[]
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  id: number
  node_id: number
  vulnclass: string
  severity: Severity
  summary: string
  state: string
  status: string
  merged_into: number
  dismissed: boolean
  dismiss_reason: string
  superseded_by_reopen?: number
}

export interface TrafficBinding {
  id: number
  finding_id: number
  snapshot_id: string
  role: string
  note: string
  position: number
}

export interface FindingDetail extends Finding {
  created_at?: string
  traffic_bindings: TrafficBinding[]
}

export interface Asset {
  id: number
  type: string
  label: string
  data: Record<string, unknown>
}

export interface TrafficExchange {
  id: string
  ts: number
  host: string
  method: string
  url_template: string
  url: string
  status: number
  content_type: string
  resp_len: number
  rewritten: boolean
  identity?: string
  tag_valid?: boolean
  client_addr?: string
}

export interface Activity {
  id: number
  exploration_id: number
  node_id?: number
  worker?: string
  kind: string
  tool?: string
  is_error?: boolean
  summary?: string
  detail?: string
  created_at?: string
}

export interface TrafficPage {
  rows: TrafficExchange[]
  total: number
}

export interface TrafficDetail {
  id: string
  request: string
  response: string
}

export interface CoverageEntry {
  surface: string
  risk_area: string
  outcome: string
  evidence: string
  reason: string
  worker?: string
  updated_at: string
}

export interface CoverageGap {
  kind: string
  surface?: string
  risk_area: string
}

export interface CoverageStats {
  entries: CoverageEntry[]
  gaps: CoverageGap[]
  unexamined: string[]
}

export interface CoverageGaps {
  untargeted_assets: Asset[]
  unresolved_intents: GraphNode[]
  unproven_goals: GraphNode[]
  unenriched_services: Asset[]
}

export interface Credential {
  id: number
  domain: string
  username: string
  password?: string
  source?: string
  note?: string
}

export interface Constraint {
  id: number
  kind: string
  text: string
}
