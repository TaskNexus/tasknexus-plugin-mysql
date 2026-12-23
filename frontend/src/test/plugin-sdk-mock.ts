import {
  createElement,
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type TextareaHTMLAttributes,
} from 'react'

export function definePlugin<T>(plugin: T): T {
  return plugin
}

export const http = {
  get: async () => ({ data: {} }),
  post: async () => ({ data: {} }),
  patch: async () => ({ data: {} }),
  put: async () => ({ data: {} }),
  delete: async () => ({ data: {} }),
}

export function listOf<T>(data: T[] | { results?: T[] }): T[] {
  return Array.isArray(data) ? data : data.results ?? []
}

export function errorMessage(error: unknown, fallback = ''): string {
  if (error instanceof Error && error.message) {
    return error.message
  }
  return fallback || String(error ?? '')
}

export function formatRelative(value: string | null | undefined): string {
  return value ?? ''
}

export const toast = {
  success: () => {},
  error: () => {},
}

export async function confirm(): Promise<boolean> {
  return true
}

export function buildPluginConfigPath(pluginId: string): string {
  return `/plugins/${pluginId}/settings`
}

export function usePermission(): boolean {
  return true
}

export function useCurrentProjectId(): number | null {
  return null
}

export function useProjects() {
  return { data: [], isLoading: false }
}

export function Badge({ children }: { children?: ReactNode }) {
  return createElement('span', null, children)
}

export function StatusDot() {
  return createElement('span')
}

export function Button({
  children,
  onClick,
  disabled,
  loading,
}: {
  children?: ReactNode
  onClick?: () => void
  disabled?: boolean
  loading?: boolean
}) {
  return createElement(
    'button',
    {
      type: 'button',
      disabled: Boolean(disabled || loading),
      'data-loading': loading ? 'true' : 'false',
      onClick,
    },
    children,
  )
}

export function Card({ children }: { children?: ReactNode }) {
  return createElement('div', null, children)
}

export function Panel({ children }: { children?: ReactNode }) {
  return createElement('div', null, children)
}

export function PanelCollapse({
  title,
  defaultOpen = true,
  children,
}: {
  title: ReactNode
  defaultOpen?: boolean
  children: ReactNode
}) {
  const [open, setOpen] = useState(defaultOpen)
  return createElement(
    'div',
    null,
    createElement('button', { type: 'button', onClick: () => setOpen((current) => !current) }, title),
    open ? createElement('div', null, children) : null,
  )
}

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return createElement('header', null, createElement('h1', null, title), children)
}

export function PageBody({ children }: { children?: ReactNode }) {
  return createElement('main', null, children)
}

export function Loading({ label }: { label?: string }) {
  return createElement('div', null, label)
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: ReactNode
  description?: ReactNode
  action?: ReactNode
}) {
  return createElement('div', null, createElement('div', null, title), description, action)
}

export function Field({
  label,
  hint,
  children,
}: {
  label?: ReactNode
  hint?: ReactNode
  required?: boolean
  children?: ReactNode
}) {
  return createElement('label', null, createElement('span', null, label), children, hint)
}

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  return createElement('input', props)
}

export function SearchInput({
  value,
  placeholder,
  onChange,
}: {
  value: string
  placeholder?: string
  onChange: (next: string) => void
}) {
  return createElement('input', {
    value,
    placeholder,
    onChange: (event: { target: { value: string } }) => onChange(event.target.value),
  })
}

export function Textarea(props: TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  const { mono: _mono, ...rest } = props
  return createElement('textarea', rest)
}

export function Select({
  value,
  options,
  disabled,
  onChange,
}: {
  value: string | number
  options: Array<{ value: string | number; label: string }>
  disabled?: boolean
  onChange: (value: string | number) => void
}) {
  return createElement(
    'select',
    {
      value,
      disabled,
      onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    },
    options.map((option) =>
      createElement('option', { key: String(option.value), value: option.value }, option.label),
    ),
  )
}

export function SegmentedControl({
  value,
  options,
  onChange,
}: {
  value: string
  options: Array<{ value: string; label: string }>
  onChange: (value: string) => void
}) {
  return createElement(
    'div',
    null,
    options.map((option) =>
      createElement(
        'button',
        {
          key: option.value,
          type: 'button',
          'data-active': option.value === value,
          onClick: () => onChange(option.value),
        },
        option.label,
      ),
    ),
  )
}

export function Tabs<V extends string>({
  value,
  items,
  onChange,
}: {
  value: V
  items: Array<{ value: V; label: ReactNode; badge?: ReactNode }>
  onChange: (value: V) => void
}) {
  return createElement(
    'div',
    { role: 'tablist' },
    items.map((item) =>
      createElement(
        'button',
        {
          key: item.value,
          type: 'button',
          role: 'tab',
          'aria-selected': item.value === value,
          onClick: () => onChange(item.value),
        },
        item.label,
        item.badge,
      ),
    ),
  )
}

export function Switch({
  checked,
  onChange,
}: {
  checked: boolean
  onChange: (checked: boolean) => void
}) {
  return createElement('input', {
    type: 'checkbox',
    checked,
    onChange: (event: { target: { checked: boolean } }) => onChange(event.target.checked),
  })
}

export function Dialog({
  open,
  title,
  children,
  footer,
}: {
  open: boolean
  title?: ReactNode
  children?: ReactNode
  footer?: ReactNode
}) {
  if (!open) {
    return null
  }
  return createElement('div', { role: 'dialog' }, createElement('h2', null, title), children, footer)
}

export function Drawer({
  open,
  title,
  description,
  children,
  footer,
}: {
  open: boolean
  title?: ReactNode
  description?: ReactNode
  children?: ReactNode
  footer?: ReactNode
}) {
  if (!open) {
    return null
  }
  return createElement(
    'div',
    { role: 'dialog', 'aria-label': typeof title === 'string' ? title : undefined },
    createElement('h2', null, title),
    description,
    children,
    footer,
  )
}

export function SettingsSection({
  title,
  description,
  badge,
  actions,
  children,
}: {
  title: ReactNode
  description?: ReactNode
  badge?: ReactNode
  actions?: ReactNode
  children?: ReactNode
}) {
  return createElement(
    'section',
    null,
    createElement('div', null, createElement('h3', null, title), badge, description, actions),
    children,
  )
}

export function SettingSwitch({
  title,
  description,
  checked,
  disabled,
  onChange,
}: {
  title: ReactNode
  description?: ReactNode
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
}) {
  return createElement(
    'label',
    null,
    createElement('span', null, title),
    description,
    createElement('input', {
      type: 'checkbox',
      checked,
      disabled,
      onChange: (event: { target: { checked: boolean } }) => onChange(event.target.checked),
    }),
  )
}

export function SecretField({
  label,
  value,
  configured,
  placeholder,
  onChange,
}: {
  label: string
  value: string
  configured?: boolean
  placeholder?: string
  onChange: (value: string) => void
}) {
  return createElement(
    'label',
    null,
    createElement('span', null, label),
    configured ? createElement('span', null, 'configured') : null,
    createElement('input', {
      type: 'password',
      value,
      placeholder,
      onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    }),
  )
}

export function ResourceToolbar({
  search,
  onSearchChange,
  searchPlaceholder,
  filters,
  summary,
  actions,
}: {
  search?: string
  onSearchChange?: (value: string) => void
  searchPlaceholder?: string
  filters?: ReactNode
  summary?: ReactNode
  actions?: ReactNode
}) {
  return createElement(
    'div',
    null,
    onSearchChange
      ? createElement('input', {
          value: search ?? '',
          placeholder: searchPlaceholder,
          onChange: (event: { target: { value: string } }) => onSearchChange(event.target.value),
        })
      : null,
    filters,
    summary,
    actions,
  )
}

export function SettingsQueryGuard({
  isLoading,
  isError,
  errorTitle,
  onRetry,
  children,
}: {
  isLoading: boolean
  isError: boolean
  errorTitle?: ReactNode
  onRetry?: () => void
  children: ReactNode
}) {
  if (isLoading) {
    return createElement('div', null, 'loading')
  }
  if (isError) {
    return createElement(
      'div',
      { role: 'alert' },
      errorTitle,
      onRetry ? createElement('button', { type: 'button', onClick: onRetry }, 'retry') : null,
    )
  }
  return createElement('div', null, children)
}
