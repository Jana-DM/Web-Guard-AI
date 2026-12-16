import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { Badge, Card, ErrorBanner, LoadingState } from './UIPrimitives'

describe('UIPrimitives', () => {
  it('renders Card with title, subtitle, action, and children', () => {
    render(
      <Card title="Scan Summary" subtitle="Latest run" action={<button>Refresh</button>}>
        <p>Body content</p>
      </Card>,
    )

    expect(screen.getByText('Scan Summary')).toBeInTheDocument()
    expect(screen.getByText('Latest run')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument()
    expect(screen.getByText('Body content')).toBeInTheDocument()
  })

  it('renders Badge and LoadingState', () => {
    render(
      <>
        <Badge label="CONFIRMED" />
        <LoadingState message="Scanning codebase..." />
      </>,
    )

    expect(screen.getByText('CONFIRMED')).toBeInTheDocument()
    expect(screen.getByText('Scanning codebase...')).toBeInTheDocument()
  })

  it('renders ErrorBanner and invokes onClose when dismissed', () => {
    const onClose = vi.fn()
    render(<ErrorBanner message="Invalid credentials" onClose={onClose} />)

    expect(screen.getByText('Invalid credentials')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button'))
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})
