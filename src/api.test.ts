import { describe, expect, it } from 'vitest'
import { queryString, ranks } from './api'

describe('workspace query parameters', () => {
  it('encodes search text and preserves boolean values', () => {
    expect(queryString({ q: 'a&b', page: 2, ascending: false })).toBe('?q=a%26b&page=2&ascending=false')
  })
  it('omits empty filters', () => {
    expect(queryString({ q: '', source_id: null, severity: undefined })).toBe('')
  })
  it('orders UI capabilities by role', () => {
    expect(Object.values(ranks)).toEqual([0, 1, 2, 3])
  })
})
