// Removes the unattached Papyrus script instances (RefID 0 = their owner form is gone) from a Fallout 4 save with
// the ReSaver library (FallrimTools, Apache 2.0) - the same call as ReSaver GUI "Clean > Remove unattached instances".
// Run with JDK 11 in source-file mode (the game must be closed):
//   java -cp "D:\Games\FallrimTools\target\ReSaver.jar;D:\Games\FallrimTools\target\lib\*" CleanUnattached.java <save.fos>
// The save is written back in place; ReSaver keeps a timestamped backup next to it. List them first with
// DumpInstances.java. Use: 2026-10-30 an orphaned ScripHounds:TurretQuest logged errors on every load.

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import resaver.ProgressModel;
import resaver.ess.ESS;
import resaver.ess.ModelBuilder;
import resaver.ess.papyrus.PapyrusElement;
import resaver.ess.papyrus.ScriptInstance;

public class CleanUnattached {
    public static void main(String[] args) throws Exception {
        Path path = Paths.get(args[0]);
        ESS ess = ESS.readESS(path, new ModelBuilder(new ProgressModel(1))).ESS;
        Set<PapyrusElement> removed = ess.getPapyrus().removeUnattachedInstances();
        Map<String, Integer> byScript = new TreeMap<>();
        for (PapyrusElement e : removed) {
            if (e instanceof ScriptInstance) {
                byScript.merge(String.valueOf(((ScriptInstance) e).getScriptName()), 1, Integer::sum);
            }
        }
        System.out.println("removed: " + removed.size());
        byScript.forEach((k, v) -> System.out.println("    " + v + " x " + k));
        if (!removed.isEmpty()) {
            System.out.println(ESS.writeESS(ess, path, false));
        }
    }
}
