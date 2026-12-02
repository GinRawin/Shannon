package app;

import app.db.Statement;
import app.util.ClassLoader;

public class ShadowUser {
  void unrelatedStatement(Statement stmt, String input) {
    stmt.executeQuery(input);
  }

  void unrelatedLoader(ClassLoader loader, String name) {
    loader.getResourceAsStream(name);
  }
}
