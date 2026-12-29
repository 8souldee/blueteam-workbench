import type { ButtonHTMLAttributes, HTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from 'react';
import { Monitor, Moon, Sun, ShieldCheck, ShieldAlert, AlertTriangle, Info } from 'lucide-react';
import type { ThemeChoice } from '../../hooks/useTheme';

/* ── Button ── */
export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'default' | 'primary' | 'defender' | 'attacker' | 'ok' | 'ghost';
  iconOnly?: boolean;
}

export function Button({ variant = 'default', iconOnly = false, className = '', type = 'button', ...rest }: ButtonProps) {
  const variantCls = variant === 'default' ? '' : `ui-btn-${variant}`;
  return (
    <button
      type={type}
      className={`ui-btn ${variantCls} ${iconOnly ? 'ui-btn-icon' : ''} ${className}`.trim()}
      {...rest}
    />
  );
}

/* ── Badge (always pairs word + optional icon) ── */
export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: 'neutral' | 'defender' | 'attacker' | 'ok' | 'warn';
  icon?: ReactNode;
}

export function Badge({ tone = 'neutral', icon, className = '', children, ...rest }: BadgeProps) {
  const cls = tone === 'neutral' ? '' : `ui-badge-${tone}`;
  return (
    <span className={`ui-badge ${cls} ${className}`.trim()} {...rest}>
      {icon}
      <span>{children}</span>
    </span>
  );
}

/* ── Panel ── */
export interface PanelProps extends HTMLAttributes<HTMLDivElement> {
  subtle?: boolean;
}

export function Panel({ subtle = false, className = '', ...rest }: PanelProps) {
  return <div className={`${subtle ? 'ui-panel-subtle' : 'ui-panel'} ${className}`.trim()} {...rest} />;
}

/* ── Inputs ── */
export function Input({ className = '', ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={`ui-input ${className}`.trim()} {...rest} />;
}

export function Select({ className = '', ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={`ui-select ${className}`.trim()} {...rest} />;
}

export function Textarea({ className = '', ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={`ui-textarea ${className}`.trim()} {...rest} />;
}

/* ── Notice ── */
export interface NoticeProps extends HTMLAttributes<HTMLDivElement> {
  tone?: 'neutral' | 'defender' | 'attacker' | 'warn' | 'ok';
  title?: string;
}

export function Notice({ tone = 'neutral', title, children, className = '', ...rest }: NoticeProps) {
  const Icon =
    tone === 'ok'
      ? ShieldCheck
      : tone === 'attacker'
        ? ShieldAlert
        : tone === 'warn'
          ? AlertTriangle
          : Info;
  const cls = tone === 'neutral' ? '' : `ui-notice-${tone}`;
  return (
    <div className={`ui-notice ${cls} ${className}`.trim()} role="status" {...rest}>
      <Icon size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
      <div style={{ minWidth: 0 }}>
        {title && <strong style={{ display: 'block', marginBottom: 2 }}>{title}</strong>}
        {children}
      </div>
    </div>
  );
}

/* ── Empty State ── */
export function EmptyState({ icon, title, description, action }: { icon?: ReactNode; title: string; description: string; action?: ReactNode }) {
  return (
    <div className="ui-empty">
      {icon}
      <strong style={{ color: 'var(--v2-text-primary)', fontSize: 'var(--v2-text-md)' }}>{title}</strong>
      <p className="v2-prose" style={{ margin: 0, fontSize: 'var(--v2-text-sm)' }}>{description}</p>
      {action && <div style={{ marginTop: 8 }}>{action}</div>}
    </div>
  );
}

/* ── Segmented Control ── */
export function SegmentedControl<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string;
  options: Array<{ value: T; label: string; icon?: ReactNode }>;
  value: T;
  onChange: (next: T) => void;
}) {
  return (
    <div className="ui-segmented" role="group" aria-label={label}>
      {options.map((opt) => (
        <button
          key={opt.value}
          type="button"
          className="ui-seg-btn"
          aria-pressed={value === opt.value}
          onClick={() => onChange(opt.value)}
        >
          {opt.icon}
          <span>{opt.label}</span>
        </button>
      ))}
    </div>
  );
}

/* ── Theme Switch (Light / Dark / System) ── */
export function ThemeSwitch({ value, onChange }: { value: ThemeChoice; onChange: (t: ThemeChoice) => void }) {
  return (
    <SegmentedControl
      label="Theme"
      value={value}
      onChange={onChange}
      options={[
        { value: 'light', label: 'Light', icon: <Sun size={14} aria-hidden="true" /> },
        { value: 'dark', label: 'Dark', icon: <Moon size={14} aria-hidden="true" /> },
        { value: 'system', label: 'System', icon: <Monitor size={14} aria-hidden="true" /> },
      ]}
    />
  );
}

/* ── Evidence Chip (non-clickable mono text) & Kbd ── */
export function EvidenceChip({ children }: { children: ReactNode }) {
  return <code className="ui-evidence">{children}</code>;
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="ui-kbd">{children}</kbd>;
}
