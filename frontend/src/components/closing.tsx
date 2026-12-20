import Image from "next/image";
import { buttonVariants } from "@/components/ui/button";

/*
  The closing call to action sits on a full-width photograph: Pawel Czerwinski's abstract
  black silk folds (Unsplash, photo 5mhH4db_79I, free under the Unsplash License). A dark
  gradient overlay is nearly opaque behind the text on the left and opens up to the image on
  the right, so the band is always dark and legible in both themes, like the code pane.
  public/closing-bg.webp is the 2400px copy.
*/
export function ClosingCta() {
  return (
    // shadow-popover is the stronger hairline ring: in the dark theme it keeps the band's edge visible
    <section aria-labelledby="closing-title" className="relative mt-24 overflow-hidden bg-[#0a0908] shadow-popover">
      <Image
        src="/closing-bg.webp"
        alt=""
        fill
        sizes="(min-width: 1200px) 1136px, 100vw"
        className="object-cover object-center"
      />
      <div
        aria-hidden
        className="absolute inset-0 bg-[linear-gradient(to_right,rgba(10,9,8,0.94)_0%,rgba(10,9,8,0.82)_38%,rgba(10,9,8,0.42)_100%)]"
      />
      <div className="relative flex flex-col items-start gap-6 px-6 py-12 sm:px-10 sm:py-16 lg:max-w-[62%]">
        <div className="flex flex-col gap-2">
          <h2 id="closing-title" className="font-heading text-3xl font-black tracking-[-0.03em] text-white sm:text-4xl">
            Have a repo in mind?
          </h2>
          <p className="max-w-[50ch] text-sm leading-relaxed text-white/75">
            Point proofpatch at a public GitHub repo, or start with one of the demo apps, and see what it can prove.
          </p>
        </div>
        <a href="#run" className={buttonVariants({ size: "lg" })}>
          Run a proof
          <span aria-hidden className="ml-1 font-normal">↗</span>
        </a>
      </div>
    </section>
  );
}
