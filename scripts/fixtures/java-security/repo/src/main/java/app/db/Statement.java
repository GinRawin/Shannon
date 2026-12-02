package app.db;

/** A same-named, unrelated type: it must never be promoted to java.sql.Statement. */
public class Statement {
  public void executeQuery(String sql) {}
}
