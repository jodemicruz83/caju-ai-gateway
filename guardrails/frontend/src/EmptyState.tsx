import type { ReactNode } from "react";
import emptyShield from "./assets/empty-state-shield.png";

type Props = {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  compact?: boolean;
};

export function EmptyState({ title, subtitle, action, compact }: Props) {
  return (
    <div className="flex flex-col items-center justify-center text-center py-10 px-4">
      <img
        src={emptyShield}
        alt=""
        className={compact ? "w-24 h-24 object-contain" : "w-28 h-28 object-contain"}
        width={compact ? 96 : 112}
        height={compact ? 96 : 112}
      />
      <h3 className="mt-4 text-sm font-semibold text-slate-900">{title}</h3>
      {subtitle ? <p className="mt-1 max-w-md text-sm text-slate-500">{subtitle}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}