v1 baseline: version=v1; health=healthy; ready=ready
v2 controlled rollout: successful
v3 failure: CrashLoopBackOff; 2 restarts; previous log: A17 intentional startup failure
v2 during failed rollout: version=v2; health=healthy; ready=ready
rollback: kubectl rollout undo successful
final recovery: version=v2; health=healthy; ready=ready
final deployment: 2/2 Ready; zero Pod restarts; 2 Service endpoints
