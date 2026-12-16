import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import type { Tags } from "@/lib/api";
import { cn } from "@/lib/utils";

/** CWE and OWASP ASVS 5.0 tags. They come from a fixed lookup by flaw class, never from a model. */
export function TagLinks({ tags, className }: { tags: Tags; className?: string }) {
  return (
    <div className={cn("flex flex-wrap gap-1.5 text-xs", className)}>
      <Tooltip>
        <TooltipTrigger
          render={
            <a
              href={tags.cwe.url}
              target="_blank"
              rel="noreferrer"
              className="rounded-[2px] border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] hover:border-foreground/50"
            />
          }
        >
          {tags.cwe.id}
        </TooltipTrigger>
        <TooltipContent>{tags.cwe.name}</TooltipContent>
      </Tooltip>
      <Tooltip>
        <TooltipTrigger
          render={
            <a
              href={tags.asvs.url}
              target="_blank"
              rel="noreferrer"
              className="rounded-[2px] border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] hover:border-foreground/50"
            />
          }
        >
          ASVS {tags.asvs.id.replace(/^v5\.0\.0-/, "5.0 ")}
        </TooltipTrigger>
        <TooltipContent>{tags.asvs.text}</TooltipContent>
      </Tooltip>
    </div>
  );
}
