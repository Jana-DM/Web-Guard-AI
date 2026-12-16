import { describe, expect, it } from 'vitest'
import { classificationStyle, formatDate, severityStyle } from './formatters'

describe('formatters', () => {
  it('formats missing or invalid dates safely', () => {
    expect(formatDate()).toBe('Never')
    expect(formatDate(null)).toBe('Never')
    expect(formatDate('not-a-date')).toBe('not-a-date')
  })

  it('formats valid ISO dates', () => {
    const result = formatDate('2026-12-01T10:00:00Z')
    expect(result).not.toBe('Never')
    expect(result).not.toBe('2026-12-01T10:00:00Z')
  })

  it('returns expected severity badge classes', () => {
    expect(severityStyle('CRITICAL')).toContain('text-red-400')
    expect(severityStyle('high')).toContain('text-orange-400')
    expect(severityStyle('medium')).toContain('text-amber-300')
    expect(severityStyle('low')).toContain('text-cyan-300')
    expect(severityStyle('info')).toContain('text-slate-300')
  })

  it('returns expected classification badge classes', () => {
    expect(classificationStyle('CONFIRMED')).toContain('text-emerald-300')
    expect(classificationStyle('POTENTIAL')).toContain('text-amber-300')
    expect(classificationStyle('NEEDS REVIEW')).toContain('text-violet-300')
    expect(classificationStyle('NOT REPRODUCED')).toContain('text-slate-400')
  })
})
