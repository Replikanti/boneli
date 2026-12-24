- Sandbox: a pod that its workload filled beyond the memory limit is no
  longer now and then reported as the host's failure. The pod's checks
  look at the anchor processes before they read the kernel's OOM counts,
  and wait up to 5 s for the count of a group kill that is still to come
  (ADR-087 D2).
