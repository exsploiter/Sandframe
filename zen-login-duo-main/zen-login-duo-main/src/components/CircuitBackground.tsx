const traces = [
  // Left side
  "M60 320 L140 320 L180 280 L240 280",
  "M40 420 L120 420 L170 370 L250 370",
  "M80 520 L160 520 L200 480 L260 480",
  "M50 620 L140 620 L190 570 L270 570",
  "M100 220 L170 220 L210 180 L280 180",
  // Right side
  "M940 320 L860 320 L820 280 L760 280",
  "M960 420 L880 420 L830 370 L750 370",
  "M920 520 L840 520 L800 480 L740 480",
  "M950 620 L860 620 L810 570 L730 570",
  "M900 220 L830 220 L790 180 L720 180",
  // Top
  "M380 40 L380 110 L420 150 L420 190",
  "M500 20 L500 90 L470 120 L470 170",
  "M620 40 L620 110 L580 150 L580 190",
  // Bottom
  "M320 760 L380 760 L420 720 L420 680",
  "M500 800 L500 740 L470 710 L470 670",
  "M680 760 L620 760 L580 720 L580 680",
];

const nodes: Array<[number, number]> = [
  [60, 320],
  [40, 420],
  [80, 520],
  [50, 620],
  [100, 220],
  [240, 280],
  [250, 370],
  [260, 480],
  [270, 570],
  [280, 180],
  [940, 320],
  [960, 420],
  [920, 520],
  [950, 620],
  [900, 220],
  [760, 280],
  [750, 370],
  [740, 480],
  [730, 570],
  [720, 180],
  [380, 40],
  [500, 20],
  [620, 40],
  [320, 760],
  [500, 800],
  [680, 760],
  [150, 700],
  [850, 700],
  [200, 120],
  [800, 120],
];

export function CircuitBackground() {
  return (
    <svg
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 h-full w-full"
      viewBox="0 0 1000 800"
      preserveAspectRatio="xMidYMid slice"
    >
      <g
        fill="none"
        stroke="var(--color-circuit)"
        strokeWidth="5"
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity="0.55"
      >
        {traces.map((d, i) => (
          <path key={i} d={d} />
        ))}
      </g>
      <g fill="var(--color-circuit-node)" opacity="0.7">
        {nodes.map(([cx, cy], i) => (
          <circle key={i} cx={cx} cy={cy} r="11" />
        ))}
      </g>
      <g
        fill="none"
        stroke="var(--color-field-border)"
        strokeWidth="5"
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity="0.6"
      >
        <path className="animate-trace" d="M40 420 L120 420 L170 370 L250 370" />
        <path className="animate-trace" d="M960 420 L880 420 L830 370 L750 370" />
        <path className="animate-trace" d="M500 20 L500 90 L470 120 L470 170" />
      </g>
    </svg>
  );
}
