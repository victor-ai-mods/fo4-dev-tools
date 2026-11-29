// Prints the change forms of the given refs in a Fallout 4 save (ReSaver library, FallrimTools, Apache 2.0): what the
// save holds for each ref over its plugin record - change flags by name, and the saved place if the ref was moved.
// Run with JDK 11 in source-file mode:
//   java -cp "D:\Games\FallrimTools\target\ReSaver.jar;D:\Games\FallrimTools\target\lib\*" RefState.java <save.fos> <FormID hex>...
// A FormID with no change form prints "no change form" (the save keeps nothing: the plugin record applies as is).

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Paths;

import resaver.ProgressModel;
import resaver.ess.ChangeFlagConstantsRefr;
import resaver.ess.ChangeForm;
import resaver.ess.ESS;
import resaver.ess.ModelBuilder;
import resaver.ess.RefID;

public class RefState {
    static int formID(RefID ref) throws Exception {
        Field f = RefID.class.getDeclaredField("FORMID");
        f.setAccessible(true);
        return (int) f.get(ref);
    }

    static String flagNames(int flags) {
        StringBuilder b = new StringBuilder();
        for (ChangeFlagConstantsRefr c : ChangeFlagConstantsRefr.values()) {
            if ((flags & (1 << c.getPosition())) != 0) {
                b.append(b.length() == 0 ? "" : ",").append(c.name().replace("CHANGE_", ""));
            }
        }
        return b.toString();
    }

    public static void main(String[] args) throws Exception {
        ESS ess = ESS.readESS(Paths.get(args[0]), new ModelBuilder(new ProgressModel(1))).ESS;
        for (int i = 1; i < args.length; i++) {
            int want = Integer.parseUnsignedInt(args[i], 16);
            boolean found = false;
            for (ChangeForm cf : ess.getChangeForms()) {
                if (formID(cf.getRefID()) != want) {
                    continue;
                }
                found = true;
                int flags = cf.getChangeFlags().FLAGS;
                System.out.printf("%08X %s flags=%08X [%s]%n", want, cf.getType(), flags, flagNames(flags));
                ByteBuffer body = cf.getBodyData();
                if (body == null) {
                    continue;
                }
                body = body.duplicate().order(ByteOrder.LITTLE_ENDIAN);
                byte[] d = new byte[body.remaining()];
                body.duplicate().get(d);
                StringBuilder hex = new StringBuilder();
                for (int k = 0; k < Math.min(d.length, 96); k++) {
                    hex.append(String.format("%02x", d[k]));
                }
                System.out.println("  body " + d.length + " bytes: " + hex);
                if ((flags & 0x2) != 0 && d.length >= 27) {       // CHANGE_REFR_MOVE: cell RefID (3) + pos (3f) + rot (3f)
                    ByteBuffer p = ByteBuffer.wrap(d, 3, 24).order(ByteOrder.LITTLE_ENDIAN);
                    System.out.printf("  moved: pos %.2f %.2f %.2f  rot(rad) %.4f %.4f %.4f%n",
                            p.getFloat(), p.getFloat(), p.getFloat(), p.getFloat(), p.getFloat(), p.getFloat());
                }
            }
            if (!found) {
                System.out.printf("%08X no change form%n", want);
            }
        }
    }
}
