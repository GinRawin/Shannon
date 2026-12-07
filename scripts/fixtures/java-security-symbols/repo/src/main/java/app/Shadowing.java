package app;

/** S07: a local must shadow the field so the receiver type is the local, not the field. */
public class Shadowing {
  private Sub client = new Sub();

  void run(Commands client) throws Exception {
    client.run("x");
  }
}
