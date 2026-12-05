import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'

vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const { default: Intercept } = await import('../Intercept')

const rules = [{ id: 'r1', pattern: 'a"b', scope: 'input', action: 'ask', description: '', enabled: true, created_at: '2026-12-01T00:00:00Z' }]

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Intercept rule help', () => {
  it('says an input rule also matches decoded strings', async () => {
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) =>
      Promise.resolve(new Response(JSON.stringify(String(input).includes('/rules') ? rules : []), { status: 200 })),
    ))
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <Intercept />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    await userEvent.click(await screen.findByRole('button', { name: 'Edit rule' }))
    expect(await screen.findByText(/decoded/)).toBeInTheDocument()
  })
})
