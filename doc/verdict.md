
Given a property `if A then B`, 

- `FSM_ERROR_STATE_REACHED` if `A` is validated but not `B` (or we have not `B` in a given delay)

- `FSM_FINAL_STATE_REACHED` if both `A` and `B` are validated

```c
static inline enum verdict_type _get_verdict( int rule_type, enum fsm_handle_event_value result ){
   switch ( rule_type ) {
   case RULE_TYPE_TEST:
      switch( result ){
      case FSM_ERROR_STATE_REACHED:
         return VERDICT_NOT_RESPECTED;
      case FSM_FINAL_STATE_REACHED:
         return VERDICT_RESPECTED;
      default:
         return VERDICT_UNKNOWN;
      }
      break;

   case RULE_TYPE_SECURITY:
      switch( result ){
      case FSM_ERROR_STATE_REACHED:
         return VERDICT_NOT_RESPECTED;
      case FSM_FINAL_STATE_REACHED:
//       return VERDICT_RESPECTED;
         return VERDICT_UNKNOWN;
      default:
         return VERDICT_UNKNOWN;
      }
      break;
   case RULE_TYPE_ATTACK:
   case RULE_TYPE_EVASION:
      switch( result ){
      case FSM_ERROR_STATE_REACHED:
         return VERDICT_UNKNOWN; //VERDICT_NOT_DETECTED;
      case FSM_FINAL_STATE_REACHED:
         return VERDICT_DETECTED;
      default:
         return VERDICT_UNKNOWN;
      }
      break;
   default:
      mmt_halt("Error 22: Property type should be a security rule or an attack.\n");
   }//end of switch
   return VERDICT_UNKNOWN;
}
```

## Alert aggregation

`output.aggregate_window_ms` in `mmt-security.conf` controls optional aggregation of repeated alert callbacks. Its default is `0` (disabled), because the historical behavior is one callback for every rule verdict and because aggregation deliberately collapses per-occurrence detail. No non-zero window is imposed: the right trade-off between output volume and detail is deployment-specific.

When the value is positive, aggregation is applied independently for each rule, verdict type and security worker thread:

- the first verdict is emitted immediately and is unchanged;
- a repeated verdict inside the window does not reach the user callback, but the rule verdict still occurs, the rule's embedded `if_satisfied` action still runs, and the internal generated-verdict count is unchanged;
- the first verdict after the window is emitted immediately. Its alert carries the number of occurrences suppressed since the previous emitted alert;
- when the security handler closes, a pending tail is flushed once. That flush uses the timestamp, packet counter and execution trace of the last suppressed verdict; because the flush represents that verdict, its count is the number of *other* occurrences suppressed since the previous emitted alert. Emitted alerts plus their suppressed counts therefore account for every verdict in the aggregation scope exactly once;
- output is therefore bounded to one alert per window for each rule, verdict type and worker, plus at most one shutdown flush.

The count is represented twice. For compatibility with existing callback consumers, including the STIX formatter of the current mmt-probe, the alert description gains `[mmt-sec aggregation: N suppressed since previous emitted alert; window W ms]`. When the execution trace is serialized synchronously inside the alert callback, its top-level JSON object also contains:

```json
"alert_aggregation":{"suppressed":2,"window_ms":1000}
```

Aggregation is deliberately not target-aware. The XML rule model does not define which attribute is a victim or target, and inferring one from `ip.dst` would be a heuristic that is wrong for rules observing scanners, servers or protocol objects. Consequently, concurrent incidents reported by the same rule and verdict type share one aggregation scope. The count preserves their volume but not one emitted alert per target; deployments that need per-target attribution should keep aggregation disabled or choose a window small enough for their reporting budget.

The suppression point is the engine's callback dispatch boundary, not rule logic and not one output file format. This is the part that belongs in mmt-security: it covers `mmt_sec_standalone`, `mmt_sec_server` and mmt-probe without changing detection, thresholds or the rule ABI. Mapping the structured count to STIX `observed-data.number_observed` is output serialization and belongs to mmt-probe; current mmt-probe versions instead carry the compatibility suffix in the rule description they already copy into the STIX bundle.
