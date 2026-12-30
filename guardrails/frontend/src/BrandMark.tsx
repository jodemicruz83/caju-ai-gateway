type BrandMarkProps = {
  size: number;
  alt: string;
  className?: string;
};

/** Option D mark: simplified SVG (16–32px) or detailed PNG (48px and up). */
export function BrandMark({ size, alt, className }: BrandMarkProps) {
  if (size <= 32) {
    const png = size <= 16 ? "/brand/option-d-mark-16.png" : "/brand/option-d-mark-32.png";
    return (
      <picture>
        <source type="image/svg+xml" srcSet="/brand/option-d-mark-small.svg" />
        <img src={png} width={size} height={size} alt={alt} className={className} decoding="async" />
      </picture>
    );
  }

  const png =
    size <= 64
      ? "/brand/option-d-mark-64.png"
      : size <= 128
        ? "/brand/option-d-mark-128.png"
        : size <= 180
          ? "/brand/option-d-mark-180.png"
          : "/brand/option-d-mark-512.png";

  return (
    <img
      src={png}
      width={size}
      height={size}
      alt={alt}
      className={className}
      decoding="async"
    />
  );
}