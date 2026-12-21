import { Outlet } from 'react-router'

export function MySQLConsoleLayout() {
  return (
    <div className="flex min-h-full flex-col">
      <Outlet />
    </div>
  )
}
