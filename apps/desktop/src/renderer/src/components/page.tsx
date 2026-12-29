import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle
} from '@constructive-io/ui/empty';
import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';

/** A scrolling pane with its content held to a readable column. */
export const Page = ({ children }: { children: ReactNode }) => (
  <div className="h-full overflow-y-auto">
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-4 p-6">{children}</div>
  </div>
);

export const PageHeader = ({
  title,
  description,
  actions
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) => (
  <div className="flex flex-wrap items-start justify-between gap-3">
    <div className="min-w-0 flex-1 basis-64">
      <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
      {description && <p className="mt-0.5 text-sm text-muted-foreground">{description}</p>}
    </div>
    {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
  </div>
);

export const EmptyState = ({
  icon: Icon,
  title,
  description,
  children,
  className
}: {
  icon: LucideIcon;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  className?: string;
}) => (
  <Empty className={className} role="status">
    <EmptyHeader>
      <EmptyMedia variant="icon">
        <Icon aria-hidden="true" />
      </EmptyMedia>
      <EmptyTitle>{title}</EmptyTitle>
      {description && <EmptyDescription>{description}</EmptyDescription>}
    </EmptyHeader>
    {children && <EmptyContent>{children}</EmptyContent>}
  </Empty>
);
