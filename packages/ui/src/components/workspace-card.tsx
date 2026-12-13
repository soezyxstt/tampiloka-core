"use client";

import { memo, type HTMLAttributes } from "react";
import { cn } from "../cn.js";

export const Badge = memo(function Badge({
  className,
  ...props
}: HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-full border border-zinc-200 bg-zinc-50 px-2.5 py-0.5 text-xs font-medium text-zinc-700",
        className,
      )}
      {...props}
    />
  );
});
Badge.displayName = "Badge";

export interface WorkspaceCardProps {
  initials: string;
  name: string;
  subtitle: string;
  roleLabel: string;
  onSelect?: () => void;
  className?: string;
}

export const WorkspaceCard = memo(function WorkspaceCard({
  initials,
  name,
  subtitle,
  roleLabel,
  onSelect,
  className,
}: WorkspaceCardProps) {
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "flex w-full items-center justify-between gap-4 rounded-2xl border border-zinc-200 bg-white p-4 text-left transition hover:border-zinc-400 hover:shadow-sm",
        className,
      )}
    >
      <div className="flex items-center gap-3">
        <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-zinc-900 text-sm font-semibold text-white">
          {initials}
        </div>
        <div>
          <div className="font-semibold text-zinc-900">{name}</div>
          <div className="text-xs text-zinc-500">{subtitle}</div>
        </div>
      </div>
      <Badge>{roleLabel}</Badge>
    </button>
  );
});
WorkspaceCard.displayName = "WorkspaceCard";
