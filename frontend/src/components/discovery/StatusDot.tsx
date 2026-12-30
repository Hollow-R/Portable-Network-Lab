export function StatusDot({ active }: { active: boolean }) {
  return (
    <span
      className={`h-1.5 w-1.5 rounded-full ${
        active ? 'bg-accent' : 'bg-slate-500'
      }`}
    />
  )
}
