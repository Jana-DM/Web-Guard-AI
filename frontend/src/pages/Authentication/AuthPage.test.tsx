import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthPage } from './AuthPage'

const mockLogin = vi.fn()
const mockRegister = vi.fn()

vi.mock('../../contexts/AuthContext', () => ({
  useAuth: () => ({
    login: mockLogin,
    register: mockRegister,
  }),
}))

describe('AuthPage', () => {
  beforeEach(() => {
    mockLogin.mockReset()
    mockRegister.mockReset()
  })

  it('submits login credentials and toggles to register mode', async () => {
    mockLogin.mockResolvedValueOnce(undefined)
    render(<AuthPage />)

    expect(screen.getByText('Web Guard AI')).toBeInTheDocument()
    expect(screen.queryByPlaceholderText('analyst@company.com')).not.toBeInTheDocument()

    fireEvent.change(screen.getByPlaceholderText('sec_analyst'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByPlaceholderText('Minimum 8 characters'), { target: { value: 'Secret123!' } })
    const submitBtn = screen.getAllByRole('button').find((b) => (b as HTMLButtonElement).type === 'submit')!
    fireEvent.click(submitBtn)

    await waitFor(() => {
      expect(mockLogin).toHaveBeenCalledWith('alice', 'Secret123!')
    })

    fireEvent.click(screen.getByRole('button', { name: 'Create Account' }))
    expect(screen.getByPlaceholderText('analyst@company.com')).toBeInTheDocument()
  })

  it('displays error banner when login fails', async () => {
    mockLogin.mockRejectedValueOnce(new Error('Invalid username or password'))
    render(<AuthPage />)

    fireEvent.change(screen.getByPlaceholderText('sec_analyst'), { target: { value: 'alice' } })
    fireEvent.change(screen.getByPlaceholderText('Minimum 8 characters'), { target: { value: 'wrong' } })
    const submitBtn = screen.getAllByRole('button').find((b) => (b as HTMLButtonElement).type === 'submit')!
    fireEvent.click(submitBtn)

    await waitFor(() => {
      expect(screen.getByText('Invalid username or password')).toBeInTheDocument()
    })
  })
})
