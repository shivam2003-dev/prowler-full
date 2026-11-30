import Image from "next/image";
import React, { useId } from "react";

import { isCloud } from "@/lib/shared/env";
import { cn } from "@/lib/utils";

import { IconSvgProps } from "../../../types/index";

const PROWLER_BRAND = {
  CLOUD: {
    name: "Prowler Cloud",
    lightLogo: "/logos/prowler-cloud-light.svg",
    darkLogo: "/logos/prowler-cloud-dark.svg",
  },
  LOCAL_SERVER: {
    name: "Prawler Cloud Scan",
    lightLogo: "/logos/prawler-cloud-scan-light.svg",
    darkLogo: "/logos/prawler-cloud-scan-dark.svg",
  },
} as const;

interface ProwlerBrandProps {
  className?: string;
}

export const ProwlerBrand = ({ className }: ProwlerBrandProps) => {
  const brand = isCloud() ? PROWLER_BRAND.CLOUD : PROWLER_BRAND.LOCAL_SERVER;

  return (
    <span
      role="img"
      aria-label={brand.name}
      className={cn("inline-grid", className)}
    >
      <Image
        src={brand.lightLogo}
        alt=""
        aria-hidden="true"
        width={200}
        height={63.14}
        unoptimized
        className="col-start-1 row-start-1 h-auto w-full dark:hidden"
      />
      <Image
        src={brand.darkLogo}
        alt=""
        aria-hidden="true"
        width={200}
        height={63.14}
        unoptimized
        className="col-start-1 row-start-1 hidden h-auto w-full dark:block"
      />
    </span>
  );
};

// Prawler shield mark: a radar sweep inside a shield. Used where only the
// square brand icon fits (wizard stepper, profile card, registry cards).
export const ProwlerShort: React.FC<IconSvgProps> = ({
  size,
  width = 30,
  height,
  ...props
}) => {
  const gradientId = useId();
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      height={size || height}
      width={size || width}
      {...props}
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#4F46E5" />
          <stop offset="1" stopColor="#06B6D4" />
        </linearGradient>
      </defs>
      <path
        d="M32 3 56 12v18c0 15.5-10 26.5-24 31C18 56.5 8 45.5 8 30V12Z"
        fill={`url(#${gradientId})`}
      />
      <g stroke="#fff" strokeWidth={3.5} strokeLinecap="round">
        <path d="M32 13a17 17 0 1 0 17 17" opacity={0.9} />
        <path d="M32 21a9 9 0 1 0 9 9" opacity={0.9} />
        <path d="M32 30 46 18" />
      </g>
      <circle cx="32" cy="30" r="3.5" fill="#fff" />
    </svg>
  );
};
