// Lists / terminates running Papyrus threads in a Fallout 4 save with the ReSaver library (FallrimTools, Apache 2.0).
// Run with JDK 11 in source-file mode:
//   java -cp "D:\Games\FallrimTools\target\ReSaver.jar;D:\Games\FallrimTools\target\lib\*" KillThreads.java <save.fos> [pattern]
// Without a pattern: one line per active script with its stack (script.function per frame).
// With a pattern: every active script that has a frame whose script or function name contains it (case-insensitive)
// is terminated (ActiveScript.zero = ReSaver GUI "Terminate") and the save is written back in place (ReSaver keeps a
// timestamped backup next to it). Use: a thread of a script deleted from the game crashes the next save
// (2026-10-14: the dev script SpotlightDev's Watch loop -> WritableStringTable::AddToStringTable access violation).

import java.nio.file.Path;
import java.nio.file.Paths;

import resaver.ProgressModel;
import resaver.ess.ESS;
import resaver.ess.ModelBuilder;
import resaver.ess.papyrus.ActiveScript;
import resaver.ess.papyrus.StackFrame;

public class KillThreads {
    public static void main(String[] args) throws Exception {
        Path path = Paths.get(args[0]);
        String pattern = args.length > 1 ? args[1].toLowerCase() : null;
        ESS ess = ESS.readESS(path, new ModelBuilder(new ProgressModel(1))).ESS;
        int killed = 0;
        for (ActiveScript s : ess.getPapyrus().getActiveScripts().values()) {
            StringBuilder stack = new StringBuilder();
            boolean match = false;
            if (s.hasStack()) {
                for (StackFrame f : s.getStackFrames()) {
                    String name = f.getScriptName() + "." + f.getEvent();
                    stack.append(stack.length() > 0 ? " <- " : "").append(name).append(f.isZeroed() ? " (zeroed)" : "");
                    if (pattern != null && name.toLowerCase().contains(pattern)) {
                        match = true;
                    }
                }
            }
            System.out.println(s.getID() + (s.isTerminated() ? " [terminated] " : " ") + (s.isSuspended() ? "[suspended] " : "")
                    + stack);
            if (match && !s.getStackFrames().stream().allMatch(f -> f.isZeroed() || f.isNative())) {
                s.zero();
                killed++;
                System.out.println("  -> terminated");
            }
        }
        if (killed > 0) {
            ESS.writeESS(ess, path, false);
            System.out.println(killed + " thread(s) terminated, written: " + path);
        }
    }
}
