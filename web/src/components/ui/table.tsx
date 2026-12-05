import * as React from "react"

import { cn } from "@/lib/utils"

interface TableProps extends React.HTMLAttributes<HTMLTableElement> {
  /** Show rows as stacked cards on small screens (default: true). */
  stackOnMobile?: boolean
}

/**
 * Copies each header cell's text onto the body cells of the same column as
 * `data-label`, so the stacked mobile layout can show column names.
 */
function labelCells(table: HTMLTableElement) {
  const headerRow = table.tHead?.rows[0]
  if (!headerRow) return
  const labels: string[] = []
  for (const th of Array.from(headerRow.cells)) {
    const text = th.textContent?.trim() ?? ""
    for (let i = 0; i < th.colSpan; i++) labels.push(text)
  }
  for (const body of Array.from(table.tBodies)) {
    for (const row of Array.from(body.rows)) {
      let col = 0
      for (const cell of Array.from(row.cells)) {
        const label = cell.colSpan === 1 ? labels[col] : undefined
        if (label) {
          if (cell.getAttribute("data-label") !== label) cell.setAttribute("data-label", label)
        } else if (cell.hasAttribute("data-label")) {
          cell.removeAttribute("data-label")
        }
        col += cell.colSpan
      }
    }
  }
}

const Table = React.forwardRef<HTMLTableElement, TableProps>(
  ({ className, stackOnMobile = true, ...props }, ref) => {
    const innerRef = React.useRef<HTMLTableElement>(null)
    React.useImperativeHandle(ref, () => innerRef.current as HTMLTableElement)

    React.useLayoutEffect(() => {
      const table = innerRef.current
      if (!table || !stackOnMobile) return
      labelCells(table)
      const observer = new MutationObserver(() => labelCells(table))
      observer.observe(table, { childList: true, subtree: true, characterData: true })
      return () => observer.disconnect()
    }, [stackOnMobile])

    return (
      <div className="relative w-full overflow-auto">
        <table
          ref={innerRef}
          data-stack={stackOnMobile ? "" : undefined}
          className={cn("w-full caption-bottom text-sm", className)}
          {...props}
        />
      </div>
    )
  }
)
Table.displayName = "Table"

const TableHeader = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <thead ref={ref} className={cn("[&_tr]:border-b", className)} {...props} />
))
TableHeader.displayName = "TableHeader"

const TableBody = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tbody
    ref={ref}
    className={cn("[&_tr:last-child]:border-0", className)}
    {...props}
  />
))
TableBody.displayName = "TableBody"

const TableFooter = React.forwardRef<
  HTMLTableSectionElement,
  React.HTMLAttributes<HTMLTableSectionElement>
>(({ className, ...props }, ref) => (
  <tfoot
    ref={ref}
    className={cn(
      "border-t bg-muted/50 font-medium [&>tr]:last:border-b-0",
      className
    )}
    {...props}
  />
))
TableFooter.displayName = "TableFooter"

const TableRow = React.forwardRef<
  HTMLTableRowElement,
  React.HTMLAttributes<HTMLTableRowElement>
>(({ className, ...props }, ref) => (
  <tr
    ref={ref}
    className={cn(
      "border-b transition-colors hover:bg-muted/50 data-[state=selected]:bg-muted",
      className
    )}
    {...props}
  />
))
TableRow.displayName = "TableRow"

const TableHead = React.forwardRef<
  HTMLTableCellElement,
  React.ThHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <th
    ref={ref}
    className={cn(
      "h-10 px-2 text-left align-middle font-medium text-muted-foreground [&:has([role=checkbox])]:pr-0 [&>[role=checkbox]]:translate-y-[2px]",
      className
    )}
    {...props}
  />
))
TableHead.displayName = "TableHead"

const TableCell = React.forwardRef<
  HTMLTableCellElement,
  React.TdHTMLAttributes<HTMLTableCellElement>
>(({ className, ...props }, ref) => (
  <td
    ref={ref}
    className={cn(
      "p-2 align-middle [&:has([role=checkbox])]:pr-0 [&>[role=checkbox]]:translate-y-[2px]",
      className
    )}
    {...props}
  />
))
TableCell.displayName = "TableCell"

const TableCaption = React.forwardRef<
  HTMLTableCaptionElement,
  React.HTMLAttributes<HTMLTableCaptionElement>
>(({ className, ...props }, ref) => (
  <caption
    ref={ref}
    className={cn("mt-4 text-sm text-muted-foreground", className)}
    {...props}
  />
))
TableCaption.displayName = "TableCaption"

export {
  Table,
  TableHeader,
  TableBody,
  TableFooter,
  TableHead,
  TableRow,
  TableCell,
  TableCaption,
}
