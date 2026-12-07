package app;

/** S08: Runtime.getRuntime().exec is a real command sink; the process is never executed here. */
public class Commands {
  void run(String host) throws Exception {
    Runtime.getRuntime().exec("ping " + host);
  }
}
