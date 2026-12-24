import { ReactNode, useEffect, useLayoutEffect, useRef, useState } from 'react';

import { Loader } from './Loader';

export type DoorState = 'closed' | 'opening' | 'closing';

export const DOOR_MOTION = {
  opening: { ms: 760, ease: 'cubic-bezier(0.4, 0, 0.15, 1)' },
  closing: { ms: 520, ease: 'cubic-bezier(0.32, 0, 0.2, 1)' }
} as const;

/** How long the panels take to reach the state the caller asked for. */
export const doorDuration = (
  state: DoorState,
  reducedMotion: boolean
): number => {
  if (reducedMotion) return 0;
  return state === 'closing' ? DOOR_MOTION.closing.ms : DOOR_MOTION.opening.ms;
};

const prefersReducedMotion = (): boolean =>
  typeof window !== 'undefined' &&
  window.matchMedia('(prefers-reduced-motion: reduce)').matches;

export const VaultDoors = ({
  state,
  working = false,
  onRest,
  children,
}: {
  state: DoorState;
  /** Animates the mark while the key is being derived. */
  working?: boolean;
  /** Fired once the panels have reached their destination. */
  onRest?: () => void;
  /** The controls shown on the closed door. */
  children?: ReactNode;
}) => {
  const reduced = prefersReducedMotion();
  const sealed = state === 'closed';
  const opening = state === 'opening';
  const face = useRef<HTMLDivElement>(null);
  const mark = useRef<HTMLDivElement>(null);
  const card = useRef<HTMLDivElement>(null);
  const [markTop, setMarkTop] = useState<number>();

  useLayoutEffect(() => {
    const container = face.current;
    const logo = mark.current;
    const controls = card.current;
    if (!sealed || !container || !logo || !controls) return;

    const captureTop = () => setMarkTop(logo.getBoundingClientRect().top - container.getBoundingClientRect().top);
    captureTop();
    const observer = new ResizeObserver(captureTop);
    observer.observe(container);
    observer.observe(controls);
    container.addEventListener('scroll', captureTop);
    return () => {
      observer.disconnect();
      container.removeEventListener('scroll', captureTop);
    };
  }, [sealed]);

  useEffect(() => {
    if (!sealed && reduced) onRest?.();
  }, [sealed, reduced, onRest]);

  if (!sealed && reduced) return null;

  const motion = opening ? DOOR_MOTION.opening : DOOR_MOTION.closing;

  return (
    <div className="absolute inset-0 z-40" aria-hidden={!sealed}>
      {!sealed &&
        (['left', 'right'] as const).map((side) => {
          const left = side === 'left';
          const animationName = `dcrypt-door-${opening ? 'open' : 'close'}-${side}`;
          return (
            <div
              key={animationName}
              data-testid={`vault-door-${side}`}
              className={`dcrypt-door-panel absolute inset-y-0 w-1/2 overflow-hidden border-border bg-background ${
                left ? 'left-0 border-r' : 'right-0 border-l'
              }`}
              style={{
                animationName,
                animationDuration: `${doorDuration(state, reduced)}ms`,
                animationTimingFunction: motion.ease,
                boxShadow: `${left ? '10px' : '-10px'} 0 28px -6px rgb(0 0 0 / 0.4)`
              }}
              onAnimationEnd={(event) => {
                if (left && event.target === event.currentTarget && event.animationName === animationName) {
                  onRest?.();
                }
              }}
            >
              <div
                className={`absolute ${
                  left ? 'left-[calc(100%+1px)] -translate-x-1/2' : 'right-[calc(100%+1px)] translate-x-1/2'
                }`}
                style={{ top: (opening ? markTop : undefined) ?? 'calc(50% - 3rem)' }}
              >
                <Loader className="h-24 w-auto" animate={false} />
              </div>
            </div>
          );
        })}

      {(sealed || opening) && (
        <div
          ref={face}
          data-testid={sealed ? 'vault-door-sealed' : undefined}
          inert={!sealed}
          className={`absolute inset-0 flex h-full flex-col items-center justify-center-safe gap-6 overflow-y-auto px-6 py-8 ${
            sealed ? 'bg-background' : 'pointer-events-none'
          }`}
        >
          <div className={`flex shrink-0 flex-col items-center gap-2 ${sealed ? '' : 'invisible'}`}>
            <div ref={mark}>
              <Loader className="h-24 w-auto" animate={working && sealed} />
            </div>
            <div className="text-center">
              <p className="text-xl font-semibold tracking-tight">Decryption</p>
              <p className="text-xs text-muted-foreground">by Constructive</p>
            </div>
          </div>
          <div
            ref={card}
            className={`w-full max-w-[360px] shrink-0 rounded-xl border border-border/80 bg-card p-6 shadow-sm ${
              sealed ? '' : 'dcrypt-door-card-away'
            }`}
          >
            <div className={sealed ? undefined : 'invisible'}>{children}</div>
          </div>
        </div>
      )}
    </div>
  );
};
