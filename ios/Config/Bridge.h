#include <stdlib.h>

char *marmotDescribe(const char *secret);
char *marmotJoin(const char *invite);
char *marmotStart(const char *dir, const char *secret);
char *marmotInvite(const char *dir, const char *secret, const char *name, int admin);
char *marmotRevoke(const char *dir, const char *secret, const char *name);
void marmotNetworkChanged(void);
void marmotStop(void);
