// Lists Papyrus script instances in a Fallout 4 save with the ReSaver library (FallrimTools, Apache 2.0).
// Run with JDK 11 in source-file mode:
//   java -cp "D:\Games\FallrimTools\target\ReSaver.jar;D:\Games\FallrimTools\target\lib\*" DumpInstances.java <save.fos> [pattern]
// Always: the unattached instances (RefID 0 = the owner form is gone; ReSaver GUI filter "Unattached instances")
// counted per script. With a pattern: every instance whose script name contains it (case-insensitive) with its
// owner RefID, the unknown field and the member variables.
// Use: 2026-10-30 a "[None].ScripHounds:TurretQuest" (unbound) still got OnPlayerLoadGame on every load.

import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import resaver.ProgressModel;
import resaver.ess.ESS;
import resaver.ess.ModelBuilder;
import resaver.ess.papyrus.MemberDesc;
import resaver.ess.papyrus.ScriptInstance;
import resaver.ess.papyrus.Variable;

public class DumpInstances {
    public static void main(String[] args) throws Exception {
        ESS ess = ESS.readESS(Paths.get(args[0]), new ModelBuilder(new ProgressModel(1))).ESS;
        String pattern = args.length > 1 ? args[1].toLowerCase() : null;
        Map<String, Integer> unattached = new TreeMap<>();
        for (ScriptInstance s : ess.getPapyrus().getScriptInstances().values()) {
            String name = String.valueOf(s.getScriptName());
            if (s.isUnattached()) {
                unattached.merge(name, 1, Integer::sum);
            }
            if (pattern == null || !name.toLowerCase().contains(pattern)) {
                continue;
            }
            System.out.println(s + (s.isUnattached() ? " UNATTACHED" : "") + (s.isUndefined() ? " UNDEFINED" : "")
                    + " unknown=" + s.getUnknown() + " state=" + s.getState());
            List<Variable> vars = s.getVariables();
            List<MemberDesc> descs = s.getDescriptors();
            for (int i = 0; i < vars.size(); i++) {
                String member = descs != null && i < descs.size() ? String.valueOf(descs.get(i)) : ("#" + i);
                System.out.println("    " + member + " = " + vars.get(i).toValueString());
            }
        }
        System.out.println("unattached instances: " + unattached.values().stream().mapToInt(Integer::intValue).sum());
        unattached.forEach((k, v) -> System.out.println("    " + v + " x " + k));
    }
}
