import React, { useEffect, useRef } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'sm' | 'md';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export function Button({
  variant = 'secondary',
  size = 'md',
  loading = false,
  disabled,
  className = '',
  children,
  type = 'button',
  ...rest
}: ButtonProps) {
  const variantClasses: Record<ButtonVariant, string> = {
    primary: 'bg-accent text-accent-fg hover:bg-accent-hover border border-transparent',
    secondary:
      'bg-surface text-ink border border-border-strong hover:bg-surface-muted',
    ghost: 'bg-transparent text-ink-secondary hover:bg-surface-muted hover:text-ink border border-transparent',
    danger: 'bg-err-soft text-err border border-err/30 hover:bg-err hover:text-white',
  };
  const sizeClasses: Record<ButtonSize, string> = {
    sm: 'h-8 px-3 text-xs gap-1.5',
    md: 'h-9 px-3.5 text-xs gap-2',
  };
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={`inline-flex items-center justify-center font-medium rounded-lg transition-colors duration-150 whitespace-nowrap shrink-0 disabled:opacity-50 disabled:pointer-events-none cursor-pointer ${variantClasses[variant]} ${sizeClasses[size]} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
}

interface IconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  label: string;
  size?: 'sm' | 'md';
  active?: boolean;
}

export const IconButton = React.forwardRef<HTMLButtonElement, IconButtonProps>(
  function IconButton(
    { label, size = 'md', active = false, className = '', children, type = 'button', ...rest },
    ref
  ) {
    const sizeCls = size === 'sm' ? 'h-7 w-7' : 'h-9 w-9';
    return (
      <button
        ref={ref}
        type={type}
        aria-label={label}
        title={rest.title ?? label}
        className={`relative inline-flex items-center justify-center rounded-lg transition-colors duration-150 shrink-0 disabled:opacity-45 disabled:pointer-events-none cursor-pointer ${
          active
            ? 'bg-accent-soft text-accent border border-accent/30'
            : 'text-ink-muted hover:text-ink hover:bg-surface-muted border border-transparent'
        } ${sizeCls} ${className}`}
        {...rest}
      >
        {children}
      </button>
    );
  }
);

interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  hint?: string;
  error?: string;
}

export const Input = React.forwardRef<HTMLInputElement, InputProps>(function Input(
  { label, hint, error, className = '', id, ...rest },
  ref
) {
  const inputId = id || (label ? `inp-${label.toLowerCase().replace(/[^a-z0-9]/g, '-')}` : undefined);
  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={inputId} className="block text-xs font-medium text-ink-secondary">
          {label}
        </label>
      )}
      <input
        ref={ref}
        id={inputId}
        className={`w-full h-9 px-3 text-xs bg-surface border rounded-lg text-ink placeholder:text-ink-muted transition-colors duration-150 ${
          error ? 'border-err' : 'border-border-strong focus:border-accent'
        } ${className}`}
        {...rest}
      />
      {hint && !error && <p className="text-[11px] text-ink-muted">{hint}</p>}
      {error && <p className="text-[11px] text-err">{error}</p>}
    </div>
  );
});

interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  hint?: string;
}

export function Select({ label, hint, className = '', id, children, ...rest }: SelectProps) {
  const selectId = id || (label ? `sel-${label.toLowerCase().replace(/[^a-z0-9]/g, '-')}` : undefined);
  return (
    <div className="space-y-1.5">
      {label && (
        <label htmlFor={selectId} className="block text-xs font-medium text-ink-secondary">
          {label}
        </label>
      )}
      <select
        id={selectId}
        className={`w-full h-9 px-3 text-xs bg-surface border border-border-strong rounded-lg text-ink transition-colors duration-150 focus:border-accent ${className}`}
        {...rest}
      >
        {children}
      </select>
      {hint && <p className="text-[11px] text-ink-muted">{hint}</p>}
    </div>
  );
}

export function StatusIndicator({
  tone,
  label,
  className = '',
}: {
  tone: 'ok' | 'warn' | 'err' | 'info' | 'muted';
  label: string;
  className?: string;
}) {
  const dotColor: Record<typeof tone, string> = {
    ok: 'bg-ok',
    warn: 'bg-warn',
    err: 'bg-err',
    info: 'bg-info',
    muted: 'bg-ink-muted',
  };
  const textColor: Record<typeof tone, string> = {
    ok: 'text-ok',
    warn: 'text-warn',
    err: 'text-err',
    info: 'text-info',
    muted: 'text-ink-muted',
  };
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${textColor[tone]} ${className}`}>
      <span className={`w-2 h-2 rounded-full shrink-0 ${dotColor[tone]}`} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function Badge({
  tone = 'neutral',
  children,
  className = '',
}: {
  tone?: 'neutral' | 'ok' | 'warn' | 'err' | 'accent';
  children: React.ReactNode;
  className?: string;
}) {
  const cls: Record<string, string> = {
    neutral: 'bg-surface-muted text-ink-secondary border-border',
    ok: 'bg-ok-soft text-ok border-ok/25',
    warn: 'bg-warn-soft text-warn border-warn/25',
    err: 'bg-err-soft text-err border-err/25',
    accent: 'bg-accent-soft text-accent border-accent/25',
  };
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded border whitespace-nowrap ${cls[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function Tabs<T extends string>({
  items,
  value,
  onChange,
  className = '',
}: {
  items: { id: T; label: string; count?: number }[];
  value: T;
  onChange: (next: T) => void;
  className?: string;
}) {
  return (
    <div
      role="tablist"
      className={`inline-flex items-center gap-1 p-1 bg-surface-muted border border-border rounded-lg ${className}`}
    >
      {items.map((item) => {
        const active = item.id === value;
        return (
          <button
            key={item.id}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onChange(item.id)}
            className={`h-7 px-3 text-xs font-medium rounded-md transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer ${
              active
                ? 'bg-surface text-ink shadow-xs border border-border'
                : 'text-ink-muted hover:text-ink border border-transparent'
            }`}
          >
            <span>{item.label}</span>
            {item.count !== undefined && (
              <span className="ml-1.5 font-mono tabular-nums text-[11px] opacity-75">
                {item.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function Dialog({
  open,
  onClose,
  title,
  description,
  maxWidth = 'max-w-lg',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  maxWidth?: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-overlay flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`w-full ${maxWidth} bg-surface border border-border-strong rounded-xl shadow-lg overflow-hidden`}
      >
        <div className="px-5 py-4 border-b border-border flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-ink">{title}</h2>
            {description && (
              <p className="text-xs text-ink-muted mt-0.5">{description}</p>
            )}
          </div>
          <IconButton label="Close dialog" size="sm" onClick={onClose}>
            <X className="w-4 h-4" />
          </IconButton>
        </div>
        <div className="p-5 max-h-[82vh] overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Confirm',
  danger = true,
  loading = false,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => Promise<void> | void;
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  loading?: boolean;
}) {
  return (
    <Dialog open={open} onClose={onClose} title={title} maxWidth="max-w-md">
      <div className="space-y-5">
        <p className="text-xs text-ink-secondary leading-relaxed">{message}</p>
        <div className="flex items-center justify-end gap-2.5">
          <Button variant="secondary" onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            variant={danger ? 'danger' : 'primary'}
            onClick={() => void onConfirm()}
            loading={loading}
          >
            {confirmLabel}
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  widthClass = 'w-full max-w-md',
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  widthClass?: string;
  children: React.ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-40 bg-overlay flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`${widthClass} h-full bg-surface border-l border-border-strong shadow-lg flex flex-col`}
      >
        <div className="px-5 py-4 border-b border-border flex items-start justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-ink truncate">{title}</h2>
            {subtitle && (
              <p className="text-xs text-ink-muted mt-0.5 truncate">{subtitle}</p>
            )}
          </div>
          <IconButton label="Close panel" size="sm" onClick={onClose}>
            <X className="w-4 h-4" />
          </IconButton>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}

export function Popover({
  open,
  onClose,
  anchorRef,
  align = 'right',
  widthClass = 'w-80',
  children,
}: {
  open: boolean;
  onClose: () => void;
  anchorRef?: React.RefObject<HTMLElement | null>;
  align?: 'left' | 'right';
  widthClass?: string;
  children: React.ReactNode;
}) {
  const boxRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handlePointer = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        boxRef.current &&
        !boxRef.current.contains(target) &&
        (!anchorRef?.current || !anchorRef.current.contains(target))
      ) {
        onClose();
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('mousedown', handlePointer);
    window.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handlePointer);
      window.removeEventListener('keydown', handleKey);
    };
  }, [open, onClose, anchorRef]);

  if (!open) return null;

  return (
    <div
      ref={boxRef}
      className={`absolute top-full mt-2 z-50 ${
        align === 'right' ? 'right-0' : 'left-0'
      } ${widthClass} bg-surface-elevated border border-border-strong rounded-xl shadow-lg p-4`}
    >
      {children}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="bg-surface border border-border rounded-xl p-10 text-center flex flex-col items-center justify-center max-w-md mx-auto">
      {icon && (
        <div className="w-10 h-10 rounded-lg bg-surface-muted border border-border flex items-center justify-center text-ink-muted mb-3">
          {icon}
        </div>
      )}
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="text-xs text-ink-muted mt-1.5 leading-relaxed">{description}</p>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function Skeleton({ className = 'h-4 w-full' }: { className?: string }) {
  return <div className={`bg-surface-muted rounded animate-pulse ${className}`} />;
}

export function ErrorBanner({
  title,
  reason,
  fixLabel,
  onFix,
  onDismiss,
}: {
  title: string;
  reason?: string;
  fixLabel?: string;
  onFix?: () => void;
  onDismiss?: () => void;
}) {
  return (
    <div
      role="alert"
      className="p-3.5 rounded-lg bg-err-soft border border-err/30 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3"
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <XCircle className="w-4 h-4 text-err shrink-0 mt-0.5" />
        <div className="min-w-0">
          <p className="font-semibold text-ink">{title}</p>
          {reason && <p className="text-ink-secondary mt-0.5 break-words">{reason}</p>}
        </div>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        {fixLabel && onFix && (
          <Button size="sm" variant="secondary" onClick={onFix}>
            {fixLabel}
          </Button>
        )}
        {onDismiss && (
          <IconButton label="Dismiss error" size="sm" onClick={onDismiss}>
            <X className="w-3.5 h-3.5" />
          </IconButton>
        )}
      </div>
    </div>
  );
}

export interface ToastMessage {
  id: string;
  tone: 'ok' | 'warn' | 'err' | 'info';
  text: string;
}

export function ToastViewport({
  toasts,
  onDismiss,
}: {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-70 flex flex-col gap-2 max-w-sm w-full pointer-events-none px-4 sm:px-0"
    >
      {toasts.map((t) => (
        <div
          key={t.id}
          className="pointer-events-auto bg-surface-elevated border border-border-strong rounded-lg shadow-lg px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-center gap-2 min-w-0">
            {t.tone === 'ok' && <CheckCircle2 className="w-4 h-4 text-ok shrink-0" />}
            {t.tone === 'warn' && <AlertTriangle className="w-4 h-4 text-warn shrink-0" />}
            {t.tone === 'err' && <XCircle className="w-4 h-4 text-err shrink-0" />}
            {t.tone === 'info' && <Info className="w-4 h-4 text-info shrink-0" />}
            <span className="text-ink truncate">{t.text}</span>
          </div>
          <IconButton label="Close notification" size="sm" onClick={() => onDismiss(t.id)}>
            <X className="w-3.5 h-3.5" />
          </IconButton>
        </div>
      ))}
    </div>
  );
}
