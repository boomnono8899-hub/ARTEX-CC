import { describe, it, expect, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ChatEvent } from '../../../lib/chat-types'
import { Transcript } from '../Transcript'

vi.stubGlobal(
  'ResizeObserver',
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
)

let seq = 0
const ev = (e: Omit<ChatEvent, 'seq' | 'time'>): ChatEvent => ({ seq: ++seq, time: '2026-12-01T00:00:00Z', ...e })

describe('Transcript subagent activity', () => {
  const lead = ev({
    kind: 'tool_use',
    tool_name: 'Agent',
    tool_id: 'toolu_lead',
    input: { description: 'Scan ports', subagent_type: 'recon', prompt: 'Scan example.com' },
  })
  const subText = ev({ kind: 'text', text: 'Running nmap.', parent_tool_use_id: 'toolu_lead' })
  const subTool = ev({ kind: 'tool_use', tool_name: 'Bash', tool_id: 'toolu_sub', input: { command: 'nmap example.com' }, parent_tool_use_id: 'toolu_lead' })
  const subResult = ev({ kind: 'tool_result', tool_id: 'toolu_sub', text: '80/tcp open', parent_tool_use_id: 'toolu_lead' })
  const after = ev({ kind: 'text', text: 'Lead continues.' })

  it('groups a running subagent under the tool call that started it', () => {
    render(<Transcript events={[lead, subText, subTool, subResult, after]} />)
    const group = screen.getByTestId('subagent-group')
    expect(within(group).getByText('recon')).toBeInTheDocument()
    expect(within(group).getByText('Scan ports')).toBeInTheDocument()
    expect(within(group).getByText('2 steps')).toBeInTheDocument()
    expect(within(group).getByText('Running nmap.')).toBeInTheDocument()
    expect(within(group).queryByText('Lead continues.')).toBeNull()
  })

  it('collapses a finished subagent until opened', async () => {
    const done = ev({ kind: 'tool_result', tool_id: 'toolu_lead', text: 'Port 80 open' })
    render(<Transcript events={[lead, subText, subTool, subResult, done, after]} />)
    const group = screen.getByTestId('subagent-group')
    expect(within(group).queryByText('Running nmap.')).toBeNull()
    await userEvent.click(within(group).getByRole('button', { name: /recon/ }))
    expect(within(group).getByText('Running nmap.')).toBeInTheDocument()
  })

  it('collapses a running subagent once it returns', () => {
    const done = ev({ kind: 'tool_result', tool_id: 'toolu_lead', text: 'Port 80 open' })
    const { rerender } = render(<Transcript events={[lead, subText, subTool, subResult]} />)
    expect(within(screen.getByTestId('subagent-group')).getByText('Running nmap.')).toBeInTheDocument()
    rerender(<Transcript events={[lead, subText, subTool, subResult, done, after]} />)
    expect(within(screen.getByTestId('subagent-group')).queryByText('Running nmap.')).toBeNull()
  })

  it('labels subagent events whose parent call is not loaded', () => {
    render(<Transcript events={[ev({ kind: 'text', text: 'Orphan step.', parent_tool_use_id: 'toolu_gone' })]} />)
    expect(screen.queryByTestId('subagent-group')).toBeNull()
    expect(screen.getByText('subagent')).toBeInTheDocument()
    expect(screen.getByText('Orphan step.')).toBeInTheDocument()
  })
})
