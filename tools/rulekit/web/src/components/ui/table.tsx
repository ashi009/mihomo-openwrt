import * as React from "react";
import { cn } from "@/lib/utils";

export function TableRegion({
  label,
  className,
  children,
}: {
  label: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div tabIndex={0} role="region" aria-label={label} className={cn("table-region", className)}>
      {children}
    </div>
  );
}

export const Table = React.forwardRef<
  HTMLTableElement,
  React.TableHTMLAttributes<HTMLTableElement> & { stackOnMobile?: boolean }
>(({ className, stackOnMobile = true, ...props }, ref) => (
  <table
    ref={ref}
    className={cn("rk-table", stackOnMobile && "rk-table-stack", className)}
    {...props}
  />
));
Table.displayName = "Table";
