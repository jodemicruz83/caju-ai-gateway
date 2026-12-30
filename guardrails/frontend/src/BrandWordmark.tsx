import { BrandMark } from "./BrandMark";

type BrandWordmarkProps = {
  size?: number;
  className?: string;
};

export function BrandWordmark({ size = 48, className }: BrandWordmarkProps) {
  return (
    <div className={className ? `brand ${className}` : "brand"}>
      <BrandMark size={size} alt="Caju AI Guardrails" className="shrink-0" />
      <span>
        Caju AI <small>Guardrails</small>
      </span>
    </div>
  );
}