import { Outlet } from 'react-router'
import { BrandLockup } from '@/components/BrandLockup'

export function AuthLayout() {
  return (
    <div className="flex min-h-screen flex-col bg-white">
      <header className="border-b border-line bg-white">
        <div className="mx-auto flex w-full max-w-5xl items-center px-4 py-4 sm:px-6">
          <BrandLockup />
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-5xl flex-1 items-center justify-center px-4 py-8 sm:px-6">
        <Outlet />
      </main>
    </div>
  )
}
