/**
 * Q1: 验证状态分布展示组件
 *
 * 2026-12-30 自动验证口径（老板要求 ≥95%、无需人工复核）：
 * - 动态确认(confirmed) = 默认配置可达的动态铁证 → 唯一计入 verified_count；
 * - 条件确认(conditional_confirmed) = 动态成立但仅非默认前提可达（单列）；
 * - 静态候选(static_confirmed) = 未动态确认（不计 verified_count）；
 * - 不可复现(not_reproducible) / 待确认(needs_context) / 误报(false_positive)。
 */
import { Badge } from "@/components/ui/badge";

interface VerificationStatusBreakdownProps {
  breakdown?: {
    confirmed: number;
    conditional_confirmed?: number;
    static_confirmed: number;
    not_reproducible: number;
    needs_context: number;
    false_positive: number;
  };
  className?: string;
  variant?: "compact" | "full";
}

export function VerificationStatusBreakdown({
  breakdown,
  className = "",
  variant = "full",
}: VerificationStatusBreakdownProps) {
  if (!breakdown) {
    return null;
  }

  const {
    confirmed,
    conditional_confirmed = 0,
    static_confirmed,
    not_reproducible,
    needs_context,
    false_positive,
  } = breakdown;

  if (variant === "compact") {
    return (
      <div className={`text-xs text-muted-foreground ${className}`}>
        默认确认 {confirmed} · 条件确认 {conditional_confirmed} / 静态候选 {static_confirmed} / 不可复现 {not_reproducible} / 待确认 {needs_context} / 误报 {false_positive}
      </div>
    );
  }

  return (
    <div className={`flex flex-wrap gap-1.5 ${className}`}>
      <Badge variant="outline" className="text-[10px] text-green-600 border-green-200">
        默认确认 {confirmed}
      </Badge>
      <Badge variant="outline" className="text-[10px] text-orange-600 border-orange-200">
        条件确认 {conditional_confirmed}
      </Badge>
      <Badge variant="outline" className="text-[10px] text-blue-600 border-blue-200">
        静态候选 {static_confirmed}
      </Badge>
      <Badge variant="outline" className="text-[10px] text-yellow-600 border-yellow-200">
        不可复现 {not_reproducible}
      </Badge>
      <Badge variant="outline" className="text-[10px] text-blue-600 border-blue-200">
        待确认 {needs_context}
      </Badge>
      <Badge variant="outline" className="text-[10px] text-red-600 border-red-200">
        误报 {false_positive}
      </Badge>
    </div>
  );
}
