package app;

/** S13: the inherited java.lang.ClassLoader method matches through proven receiver ancestry. */
public class Reloader {
  void load(MyLoader loader, String name) {
    loader.getResourceAsStream(name);
  }
}
