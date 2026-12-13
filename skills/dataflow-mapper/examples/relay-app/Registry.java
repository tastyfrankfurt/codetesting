// Third sample target: relay route registry. Deliberately vulnerable. Never build or run it.
package relay;

import java.util.HashMap;
import java.util.Map;

public class Registry {
    private static Registry instance;
    private final Map<String, String> routes = new HashMap<>();

    private Registry() {
        routes.put("default", "https://upstream.example.com");
    }

    public static Registry getInstance() {
        if (instance == null) {
            synchronized (Registry.class) {
                if (instance == null) {
                    instance = new Registry();
                }
            }
        }
        return instance;
    }

    private static class Holder {
        static final Registry INSTANCE = new Registry();
    }

    public static Registry getSafeInstance() {
        return Holder.INSTANCE;
    }

    public String lookup(String name) {
        return routes.get(name);
    }

    public void startReaper(Runnable sweep) {
        Thread reaperThread = new Thread(sweep, "reaper");
        reaperThread.run();
    }

    public void startReaperSafe(Runnable sweep) {
        Thread reaperThread = new Thread(sweep, "reaper");
        reaperThread.start();
    }
}
