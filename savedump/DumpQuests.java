// Dumps quest change forms (QUST) of a Fallout 4 save with the ReSaver library (FallrimTools, Apache 2.0).
// Run with JDK 11 in source-file mode:
//   java -cp "D:\Games\FallrimTools\target\ReSaver.jar;D:\Games\FallrimTools\target\lib\*" DumpQuests.java <save.fos>
// One line per quest change form: FormID, change flags, quest flags, done stages, run data (aliases with their
// refs), or the raw body in hex when ReSaver cannot parse it. Names are added by savedump.py.

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Optional;

import resaver.ProgressModel;
import resaver.ess.ChangeForm;
import resaver.ess.ChangeFormData;
import resaver.ess.ESS;
import resaver.ess.Element;
import resaver.ess.GeneralElement;
import resaver.ess.ModelBuilder;

public class DumpQuests {
    static Object field(Object owner, String name) throws Exception {
        Field f = owner.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(owner);
    }

    static String describe(Object value) throws Exception {
        if (value == null) {
            return "-";
        }
        if (value instanceof Object[]) {
            StringBuilder b = new StringBuilder("[");
            for (Object o : (Object[]) value) {
                b.append(b.length() > 1 ? "; " : "").append(describe(o));
            }
            return b.append("]").toString();
        }
        if (value.getClass().getSimpleName().equals("QuestRunDataItem2")
                || value.getClass().getSimpleName().equals("QuestRunDataItem3")) {
            return ((GeneralElement) value).getValues().toString();
        }
        return value.toString();
    }

    static String hex(ByteBuffer body) {
        StringBuilder b = new StringBuilder();
        ByteBuffer d = body.duplicate();
        while (d.hasRemaining()) {
            b.append(String.format("%02x", d.get()));
        }
        return b.toString();
    }

    // 3-byte RefIDs (big-endian; top 2 bits = type) that can stand for formID in this save: type 1 "default"
    // (FormID of the first master as is) and type 0 = 1-based index into the save's FormID array.
    static java.util.List<Integer> refIDsOf(ESS ess, int formID) {
        java.util.List<Integer> out = new java.util.ArrayList<>();
        if ((formID & 0xFF000000) == 0) {
            out.add(0x400000 | formID);
        }
        int[] ids = ess.getFormIDs();
        for (int i = 0; i < ids.length; i++) {
            if (ids[i] == formID) {
                out.add(i + 1);
            }
        }
        return out;
    }

    // find=<FormID hex>,... : every change form whose raw body holds one of their RefIDs (any byte offset, so
    // expect some false hits; the offsets say where).
    static void find(ESS ess, String list) {
        for (String hexID : list.split(",")) {
            int formID = Integer.parseUnsignedInt(hexID, 16);
            java.util.List<Integer> refs = refIDsOf(ess, formID);
            System.out.println("FIND " + String.format("%08X", formID) + " as RefIDs "
                    + refs.stream().map(r -> String.format("%06X", r)).collect(java.util.stream.Collectors.toList()));
            for (ChangeForm cf : ess.getChangeForms()) {
                ByteBuffer body = cf.getBodyData();
                if (body == null) {
                    continue;
                }
                byte[] d = new byte[body.remaining()];
                body.duplicate().get(d);
                for (int r : refs) {
                    for (int i = 0; i + 3 <= d.length; i++) {
                        if ((d[i] & 0xFF) == (r >>> 16) && (d[i + 1] & 0xFF) == ((r >>> 8) & 0xFF) && (d[i + 2] & 0xFF) == (r & 0xFF)) {
                            System.out.println("  " + cf.getType() + " " + cf.getRefID() + " changeflags=" + cf.getChangeFlags()
                                    + " offset " + i + " of " + d.length + " body=" + hex(ByteBuffer.wrap(d, 0, Math.min(d.length, 160)).slice()));
                        }
                    }
                }
            }
        }
    }

    public static void main(String[] args) throws Exception {
        ESS ess = ESS.readESS(Paths.get(args[0]), new ModelBuilder(new ProgressModel(1))).ESS;
        ESS.ESSContext ctx = ess.getContext();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("find=")) {
                find(ess, args[i].substring(5));
                return;
            }
        }
        int parsed = 0, failed = 0;
        for (ChangeForm cf : ess.getChangeForms()) {
            if (cf.getType() != ChangeForm.Type.QUST) {
                continue;
            }
            StringBuilder line = new StringBuilder();
            line.append("QUST ").append(cf.getRefID()).append(" changeflags=").append(cf.getChangeFlags());
            ChangeFormData data = null;
            try {
                data = cf.getData(Optional.empty(), ctx, true);
            } catch (RuntimeException ex) {
                data = null;
            }
            if (data != null && data.getClass().getSimpleName().equals("ChangeFormQust")) {
                parsed++;
                line.append(" questflags=").append(describe(field(data, "QUEST_FLAGS")));
                line.append(" stages=").append(describe(field(data, "QUEST_STAGES")));
                line.append(" objectives=").append(describe(field(data, "QUEST_OBJECTIVES")));
                Object run = field(data, "QUEST_RUN_DATA");
                if (run != null) {
                    line.append(" run.unk=").append(field(run, "UNK"));
                    line.append(" run.items1=").append(describe(field(run, "ITEMS1")));
                    line.append(" run.items2=").append(describe(field(run, "ITEMS2")));
                    line.append(" run.flag=").append(field(run, "FLAG"));
                }
                line.append(" alreadyRun=").append(field(data, "ALREADY_RUN"));
            } else {
                failed++;
                ByteBuffer body = cf.getBodyData();
                line.append(" UNPARSED body=").append(body == null ? "-" : hex(body));
            }
            System.out.println(line);
        }
        System.err.println("quest change forms: " + parsed + " parsed, " + failed + " not parsed");
    }
}
