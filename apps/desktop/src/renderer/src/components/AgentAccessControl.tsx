import { Tabs, TabsList, TabsTrigger } from '@constructive-io/ui/tabs';

import type { AgentAccess } from '../../../shared/api';

export const AGENT_ACCESS: { value: AgentAccess; label: string; means: string }[] = [
  { value: 'never', label: 'Never', means: 'Agents cannot see this item.' },
  {
    value: 'ask',
    label: 'Ask me',
    means: 'Agents can ask to borrow it for one command. You approve each request.',
  },
  {
    value: 'allow',
    label: 'Allow',
    means: 'Agents can use it without asking, whenever Decryption is unlocked.',
  },
];

/** What a level means, in the words shown beside the control. */
export const agentAccessMeans = (access: AgentAccess): string =>
  AGENT_ACCESS.find((option) => option.value === access)?.means ?? '';

/** The three-way choice of what agents may do with one item. */
export const AgentAccessControl = ({
  value,
  onChange,
  disabled,
  label = 'What agents may do with this item',
}: {
  value: AgentAccess;
  onChange: (access: AgentAccess) => void;
  disabled?: boolean;
  label?: string;
}) => (
  <Tabs value={value} onValueChange={(next) => onChange(next as AgentAccess)}>
    <TabsList aria-label={label}>
      {AGENT_ACCESS.map((option) => (
        <TabsTrigger key={option.value} value={option.value} disabled={disabled}>
          {option.label}
        </TabsTrigger>
      ))}
    </TabsList>
  </Tabs>
);
