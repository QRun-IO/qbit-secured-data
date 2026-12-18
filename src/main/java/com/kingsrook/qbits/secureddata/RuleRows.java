/*
 * Copyright (c) 2021-2025 Kingsrook, LLC
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * QQQ - Low-code Application Framework for Engineers.
 * Copyright (C) 2021-2025.  Kingsrook, LLC
 * 651 N Broad St Ste 205 # 6917 | Middletown DE 19709 | United States
 * contact@kingsrook.com
 * https://github.com/Kingsrook/
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.kingsrook.qbits.secureddata;


import java.util.List;
import java.util.function.Supplier;
import com.kingsrook.qqq.backend.core.model.data.QRecord;


/*******************************************************************************
 ** One kind of rule rows a node keeps in memory (classifications, policies or
 ** active retention rules): read once per version, never used unread past
 ** SecuredDataRuntime.MAX_RULE_AGE, and safe against a read that asks for the
 ** same rows again.
 **
 ** Not synchronized: every call must be made holding the owner's lock (the
 ** runtime's rule lock for classifications and retention rules, the resolver's
 ** monitor for policies). That lock is what makes the re-entry answer below
 ** private to one thread: while a read is running, only the thread running it
 ** can get in here; every other thread waits for the lock and is given the rows
 ** that read returns.
 **
 ** Re-entry: reading rule rows is itself a query, and anything that runs inside
 ** it (a table customizer, a record-security lookup, a value provider) may ask a
 ** question that needs the very rows being read. Such a nested question is
 ** answered with the rows this node held when the read began - the answer every
 ** request was given until now, and no rows before the first read - and never
 ** starts another read. The request that started the read gets the new rows.
 **
 ** Failure: a read that throws leaves the previous rows and version in place
 ** and is not remembered, so the next question reads again. The previous rows
 ** are never handed to a request in place of rows that could not be read.
 *******************************************************************************/
final class RuleRows
{
   private List<QRecord> rows = List.of();
   private long          version;
   private long          loadedAt;
   private boolean       loaded;
   private boolean       reading;



   /*******************************************************************************
    ** The rows of this version, reading them when the rows held are of another
    ** version, too old, or were never read.
    **
    ** @param currentVersion the owner's invalidation clock, read by the caller
    **                       before this call: a change during the read leaves a
    **                       version that no longer matches, so the next question
    **                       reads again
    ** @param read           the query; whatever it throws is thrown to the caller
    *******************************************************************************/
   List<QRecord> get(long currentVersion, Supplier<List<QRecord>> read)
   {
      if(loaded && version == currentVersion && !SecuredDataRuntime.tooOld(loadedAt))
      {
         return (rows);
      }
      if(reading)
      {
         ///////////////////////////////////////////////////////////////////////////
         // the read that is running on this thread asked for its own rows: give //
         // it the rows held when it began, and do not start another read        //
         ///////////////////////////////////////////////////////////////////////////
         return (rows);
      }
      reading = true;
      try
      {
         long          startedAt = System.nanoTime();
         List<QRecord> fresh     = List.copyOf(read.get());
         rows = fresh;
         version = currentVersion;
         loadedAt = startedAt;
         loaded = true;
      }
      finally
      {
         reading = false;
      }
      return (rows);
   }
}
