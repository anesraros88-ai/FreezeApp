package com.awu.weaknet.service

import kotlinx.coroutines.flow.MutableStateFlow

/**
 * حالة أداة Freeze (Lag Switch)
 */
object LagState {

    /** هل التجميد مفعل حالياً؟ */
    val freezeActive = MutableStateFlow(false)

    /** هل وضع الشبح (تأخير مستمر) مفعل؟ */
    val ghostActive = MutableStateFlow(false)

    /** مدة التجميد بالميلي ثانية (Chrono) */
    val chronoMs = MutableStateFlow(800L)

    /** التأخير العادي بالميلي ثانية (Delay) */
    val delayMs = MutableStateFlow(0L)
}
