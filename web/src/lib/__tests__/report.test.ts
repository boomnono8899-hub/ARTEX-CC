import { describe, it, expect } from 'vitest'
import { generateFullReport, generateReport, goalLabel } from '../report'
import type { Activity, EngagementData, Finding } from '../types'

describe('generateFullReport', () => {
  it('handles activity entries the server sent without a summary', () => {
    const engagement: EngagementData = {
      task_id: 1,
      exploration_id: 1,
      description: '',
      goal: 'test',
      goals: [],
      open_intents: [],
      running_intents: [],
      recent_done_intents: [],
      done_intents_total: 0,
      frontier_open: 0,
      findings_total: 0,
      findings_dismissed: 0,
      findings_merged: 0,
      facts: 0,
      finding_list: [],
      recent_facts: [],
      coverage: {},
      task_credentials: [],
      hints: [],
    }
    const activity: Activity[] = [
      { id: 1, exploration_id: 1, kind: 'scan', created_at: '2026-01-01T00:00:00Z' },
      { id: 2, exploration_id: 1, kind: 'scan', summary: 'nmap | top ports', created_at: '2026-01-01T00:00:00Z' },
    ]
    const md = generateFullReport(engagement, [], [], activity)
    expect(md).toContain('nmap \\| top ports')
  })

  it('counts met goals and labels them by text', () => {
    const engagement = {
      task_id: 1, exploration_id: 1, description: '', goal: 'test',
      goals: [
        { id: 2, state: 'met', text: 'Domain admin', vulnclass: 'auth_bypass' },
        { id: 3, state: 'open', text: 'Read the HR share' },
        { id: 4, state: 'abandoned' },
      ],
      open_intents: [], running_intents: [], recent_done_intents: [], done_intents_total: 0,
      frontier_open: 0, findings_total: 0, findings_dismissed: 0, findings_merged: 0, facts: 0,
      finding_list: [], recent_facts: [], coverage: {}, task_credentials: [], hints: [],
    } as unknown as EngagementData
    const md = generateFullReport(engagement, [], [], [])
    expect(md).toContain('| Goals met / total | 1 / 3 |')
    expect(md).toContain('| Domain admin | met |')
    expect(md).toContain('| Goal #4 | abandoned |')
  })

  it('labels goal nodes from their payload text', () => {
    expect(goalLabel({ id: 7, kind: 'goal', state: 'open', payload: { text: 'Pivot to the DMZ' } })).toBe('Pivot to the DMZ')
    expect(goalLabel({ id: 8, kind: 'goal', state: 'open', payload: {} })).toBe('Goal #8')
  })

  it('lists every hint with its state', () => {
    const engagement = {
      goals: [], open_intents: [], running_intents: [], recent_done_intents: [], finding_list: [], recent_facts: [],
      task_credentials: [], coverage: {}, done_intents_total: 0,
      hints: [
        { id: 1, kind: 'hint', state: 'active', payload: { text: 'Try the admin panel' } },
        { id: 2, kind: 'hint', state: 'consumed', payload: { text: 'Check backups', consumed_by: 'qa-alice', consumed_at: '2026-11-25T12:00:00Z', consume_note: 'queued intent 9' } },
        { id: 3, kind: 'hint', state: 'active', payload: { text: 'Old lead', expires_at: '2020-01-01T00:00:00Z' }, expired: true },
        { id: 4, kind: 'hint', state: 'active', payload: { text: 'Clock skew', expires_at: '2000-01-01T00:00:00Z' } },
      ],
    } as unknown as EngagementData
    const md = generateFullReport(engagement, [], [], [])
    expect(md).toContain('- Try the admin panel (active)')
    expect(md).toContain('- Check backups (consumed by qa-alice at 2026-11-25T12:00:00Z: queued intent 9)')
    expect(md).toContain('- Old lead (expired at 2020-01-01T00:00:00Z)')
    expect(md).toContain('- Clock skew (active)')
  })
})

describe('generateReport', () => {
  it('keeps a superseded finding and marks it', () => {
    const findings: Finding[] = [
      { id: 1, node_id: 11, vulnclass: 'xss', severity: 'high', summary: 'Reflected XSS', state: 'confirmed', status: 'confirmed', merged_into: 0, dismissed: false, dismiss_reason: '', superseded_by_reopen: 7 },
      { id: 2, node_id: 12, vulnclass: 'sqli', severity: 'low', summary: 'Blind SQLi', state: 'confirmed', status: 'confirmed', merged_into: 0, dismissed: false, dismiss_reason: '' },
    ]
    const md = generateReport(findings)
    expect(md).toContain('Reflected XSS')
    expect(md.match(/\*\*Superseded:\*\* intent #7 was reopened for a redo/g)).toHaveLength(1)
  })
})
