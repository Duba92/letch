import { useId } from 'react';

interface LetCheckLogoProps {
  size?: number;
  className?: string;
}

export function LetCheckLogo({ size = 28, className = '' }: LetCheckLogoProps) {
  const uid = useId().replace(/:/g, '');
  const bgId = `lc-bg-${uid}`;
  const strokeId = `lc-stroke-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className={`shrink-0 ${className}`.trim()}
    >
      <defs>
        <linearGradient
          id={bgId}
          x1="4"
          y1="2"
          x2="28"
          y2="30"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#13294B" />
          <stop offset="100%" stopColor="#081121" />
        </linearGradient>
        <linearGradient
          id={strokeId}
          x1="6"
          y1="3"
          x2="26"
          y2="29"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#6EE7B7" />
          <stop offset="50%" stopColor="#34D399" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
      </defs>
      <path
        d="M16 2.5L27 6.8V15.2C27 22.1 22.3 27.6 16 29.8C9.7 27.6 5 22.1 5 15.2V6.8L16 2.5Z"
        fill={`url(#${bgId})`}
        stroke={`url(#${strokeId})`}
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <circle
        cx="16"
        cy="15.2"
        r="6.1"
        stroke="#34D399"
        strokeOpacity="0.36"
        strokeWidth="1.4"
      />
      <path
        d="M11.6 15.3L14.7 18.4L21.6 11.4"
        stroke="#34D399"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M14.7 18.4L21.6 11.4"
        stroke="#ECFDF5"
        strokeOpacity="0.65"
        strokeWidth="0.9"
        strokeLinecap="round"
      />
    </svg>
  );
}
