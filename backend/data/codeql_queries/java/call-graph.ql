/**
 * @name Call graph from Spring controller endpoints
 * @description For each method annotated with @*Mapping, output the
 *              transitively reachable callables — used to assemble
 *              per-interface scope for the AI engine. See ADR-0015 §5.
 * @kind table
 * @id gitlab-scanner/java/call-graph-from-endpoints
 */

import java

/**
 * Heuristic: a Spring REST endpoint handler is any method annotated
 * with a class whose name ends in "Mapping" — covers @GetMapping,
 * @PostMapping, @RequestMapping, @PutMapping, @DeleteMapping, @PatchMapping.
 */
predicate isEndpointHandler(Callable c) {
  exists(Annotation a |
    a = c.getAnAnnotation() and
    a.getType().getName().regexpMatch(".*Mapping")
  )
}

/**
 * Reflexive transitive closure of `Callable.calls()`. We include `s = t`
 * so the handler itself is in its own reachable set.
 *
 * NOTE: this is fast on tight call chains but can blow up on
 * Spring services with deep DI. CodeQL's default optimizer handles it,
 * but if scans get slow, consider adding a depth bound.
 */
predicate transitivelyCalls(Callable s, Callable t) {
  s = t or
  exists(Callable mid |
    s.calls(mid) and transitivelyCalls(mid, t)
  )
}

/**
 * Output: one row per (handler, reachable) edge, with reachable's source
 * location. The application's call-graph-resolver parses this to assemble
 * the per-interface code scope for AI scanning.
 */
from Callable handler, Callable reachable, File f
where
  isEndpointHandler(handler) and
  transitivelyCalls(handler, reachable) and
  f = reachable.getCompilationUnit().getFile() and
  // Skip tests and external library code — only project source counts
  not f.getRelativePath().regexpMatch(".*/src/test/.*") and
  not f.getRelativePath().regexpMatch(".*/test/.*")
select
  handler.getQualifiedName()   as handler_fqn,
  reachable.getQualifiedName() as reachable_fqn,
  f.getRelativePath()           as file_path,
  reachable.getLocation().getStartLine() as start_line,
  reachable.getLocation().getEndLine()   as end_line
