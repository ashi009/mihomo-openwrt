import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type = "text", ...props }, ref) => (
  <input
    ref={ref}
    type={type}
    className={cn(
      "h-8 w-full rounded-md border border-[var(--border)] bg-[var(--surface)] px-2.5 text-[13px] text-[var(--foreground)] placeholder:text-[var(--muted-foreground)] transition-[border-color] duration-150 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";
